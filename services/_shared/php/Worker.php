<?php
// NexaLink worker runtime for PHP (media). Same contract as the Python and Node runtimes: RPC on the appnet address
// :7000, one job at a time (a single serving process), observations to the validator, control API.
declare(strict_types=1);

namespace NexaLink;

final class OpError extends \Exception
{
    public function __construct(string $message, public string $kind = 'error', public int $status = 422, public array $detail = [])
    {
        parent::__construct($message);
    }
}

final class Context
{
    public array $fetches = [];
    public array $extraOutput = [];

    public function __construct(public Worker $worker, public string $jobId, public string $op, public ?string $lab,
                                public string $mode, public array $params, public array $actor, public string $trigger)
    {
    }

    public function slot(string $name, string $default = ''): string
    {
        return $this->worker->slots[$name] ?? $default;
    }

    public function record(array $fetch): void
    {
        if (count($this->fetches) < 400) {
            $this->fetches[] = ['at' => microtime(true)] + $fetch;
        }
    }

    public function output(string $text): void
    {
        $this->extraOutput[] = $text;
    }

    public function secure(): bool
    {
        return $this->mode === 'secure';
    }
}

final class Worker
{
    public array $ops = [];
    public array $modes = [];
    public array $slots = [];
    public array $generations = [];
    /** @var callable[] */
    public array $seedHooks = [];
    /** @var callable[] */
    public array $resetHooks = [];
    public array $secrets = [];
    public string $defaultMode;
    private float $started;

    public function __construct(public string $name, public string $engine, public array $versions, public string $imdsPolicy = 'optional')
    {
        $this->secrets = self::readSecrets();
        $this->defaultMode = getenv('NEXALINK_DEFAULT_MODE') ?: 'vulnerable';
        $this->started = microtime(true);
    }

    private static function readSecrets(): array
    {
        $out = [];
        $fd = @fopen('php://fd/3', 'r');
        if ($fd === false) {
            return $out;
        }
        $text = stream_get_contents($fd) ?: '';
        fclose($fd);
        foreach (explode("\n", $text) as $line) {
            $i = strpos($line, '=');
            if ($i > 0) {
                $out[trim(substr($line, 0, $i))] = trim(substr($line, $i + 1));
            }
        }
        return $out;
    }

    public function labOp(string $name, string $lab, callable $vulnerable, callable $secure): void
    {
        $this->ops[$name] = ['lab' => $lab, 'vulnerable' => $vulnerable, 'secure' => $secure];
        $this->modes[$lab] ??= $this->defaultMode;
    }

    public function baselineOp(string $name, callable $fn): void
    {
        $this->ops[$name] = ['lab' => null, 'baseline' => $fn];
    }

    public function labs(): array
    {
        $labs = array_values(array_unique(array_filter(array_map(fn ($o) => $o['lab'], $this->ops))));
        sort($labs);
        return $labs;
    }

    private function observe(string $kind, array $payload): void
    {
        $url = rtrim(getenv('VALIDATOR_OBSERVER_URL') ?: 'http://validator:7101', '/') . '/v1/observe';
        $ch = curl_init($url);
        curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 3,
            CURLOPT_PROTOCOLS_STR => 'http', CURLOPT_NOPROXY => '*',
            CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'X-Observer-Token: ' . ($this->secrets['OBSERVER_TOKEN'] ?? '')],
            CURLOPT_POSTFIELDS => json_encode(['kind' => $kind, 'worker' => $this->name] + $payload, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE)]);
        if (curl_exec($ch) === false) {
            fwrite(STDERR, "observer: $kind not delivered (" . curl_error($ch) . ")\n");
        }
    }

    public function run(string $opName, array $params, array $actor, string $trigger = 'interactive', bool $baseline = false): array
    {
        $op = $this->ops[$opName] ?? null;
        if ($op === null) {
            return [404, ['ok' => false, 'error' => 'unknown operation', 'error_kind' => 'unknown_op']];
        }
        $lab = null;
        $mode = 'secure';
        if ($baseline || $op['lab'] === null) {
            $fn = $op['baseline'] ?? $op['secure'];
        } else {
            $lab = $op['lab'];
            $mode = $this->modes[$lab] ?? $this->defaultMode;
            $fn = $mode === 'vulnerable' ? $op['vulnerable'] : $op['secure'];
        }
        $ctx = new Context($this, bin2hex(random_bytes(8)), $opName, $lab, $mode, $params, $actor, $trigger);
        $started = microtime(true);
        $status = 200;
        $errorKind = null;
        if ($lab !== null) {
            $this->observe('job.start', ['job_id' => $ctx->jobId, 'lab' => $lab, 'op' => $opName, 'mode' => $mode,
                'trigger' => $trigger, 'actor' => $actor, 'started_at' => $started, 'inputs' => $params]);
        }
        try {
            $data = $fn($ctx, $params, $actor);
            $result = ['ok' => true, 'result' => $data ?? new \stdClass()];
        } catch (OpError $e) {
            $errorKind = $e->kind;
            $status = $e->status;
            $result = ['ok' => false, 'error' => $e->getMessage(), 'error_kind' => $e->kind, 'detail' => $e->detail];
        } catch (\Throwable $e) {
            fwrite(STDERR, "media: $e\n");
            $errorKind = 'internal';
            $status = 500;
            $result = ['ok' => false, 'error' => 'Something went wrong. Try again later.', 'error_kind' => 'internal'];
        }
        $ended = microtime(true);
        if ($lab !== null) {
            foreach ($ctx->fetches as $f) {
                $this->observe('fetch', ['job_id' => $ctx->jobId, 'lab' => $lab] + $f);
            }
            $text = json_encode($result, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
            $text = substr(implode("\n", array_merge([$text], $ctx->extraOutput)), 0, 262144);
            $this->observe('output', ['job_id' => $ctx->jobId, 'lab' => $lab, 'text' => $text]);
            $this->observe('job.end', ['job_id' => $ctx->jobId, 'lab' => $lab, 'ended_at' => $ended,
                'ok' => (bool) $result['ok'], 'error_kind' => $errorKind]);
        }
        $result['meta'] = ['op' => $opName, 'mode' => $mode, 'job_id' => $ctx->jobId,
            'elapsed_ms' => (int) round(($ended - $started) * 1000), 'error_kind' => $errorKind];
        return [$status, $result];
    }

    public function applySlots(array $slots): void
    {
        foreach ($slots as $k => $v) {
            $this->slots[(string) $k] = (string) $v;
        }
        foreach ($this->seedHooks as $hook) {
            $hook($slots);
        }
    }

    public function info(): array
    {
        $labs = [];
        foreach ($this->labs() as $lab) {
            $labs[$lab] = ['mode' => $this->modes[$lab] ?? $this->defaultMode, 'generation' => $this->generations[$lab] ?? 0];
        }
        $ops = [];
        foreach ($this->ops as $k => $o) {
            $ops[$k] = $o['lab'];
        }
        ksort($ops);
        $slots = array_keys($this->slots);
        sort($slots);
        return ['service' => $this->name, 'engine' => $this->engine, 'versions' => $this->versions,
            'imds_policy' => $this->imdsPolicy, 'labs' => $labs, 'operations' => $ops, 'slots' => $slots,
            'process' => SelfReport::report(), 'uptime_s' => (int) (microtime(true) - $this->started)];
    }

    private function keyOk(Request $req, string $header, string $secret, bool $hashed): bool
    {
        $given = $req->header($header);
        $want = $this->secrets[$secret] ?? '';
        if ($given === '' || $want === '') {
            return false;
        }
        return hash_equals($want, $hashed ? hash('sha256', $given) : $given);
    }

    public function handle(Request $req): Response
    {
        if ($req->method === 'GET' && $req->path === '/healthz') {
            return Response::json(['ok' => true, 'service' => $this->name, 'engine' => $this->engine,
                'client_versions' => $this->versions, 'imds_policy' => $this->imdsPolicy]);
        }
        if ($req->method === 'POST' && preg_match('#^/v1/(ops|baseline)/([a-z0-9_.-]+)$#', $req->path, $m)) {
            if (!$this->keyOk($req, 'X-NexaLink-Service-Key', 'SERVICE_KEY_SHA256', true)) {
                return Response::json(['error' => 'forbidden'], 403);
            }
            $body = $req->json();
            if ($body === null) {
                return Response::json(['error' => 'invalid JSON body'], 400);
            }
            [$status, $result] = $this->run($m[2], (array) ($body['params'] ?? []), (array) ($body['actor'] ?? []),
                (string) ($body['trigger'] ?? 'interactive'), $m[1] === 'baseline');
            return Response::json($result, $status);
        }
        if (str_starts_with($req->path, '/v1/control/')) {
            if (!$this->keyOk($req, 'X-NexaLink-Control-Key', 'CONTROL_KEY', false)) {
                return Response::json(['error' => 'forbidden'], 403);
            }
            $body = $req->json() ?? [];
            if ($req->method === 'GET' && preg_match('#^/v1/control/(status|info)$#', $req->path)) {
                return Response::json($this->info());
            }
            if ($req->method === 'POST' && $req->path === '/v1/control/seed') {
                $this->applySlots((array) ($body['slots'] ?? []));
                return Response::json(['ok' => true]);
            }
            if ($req->method === 'POST' && preg_match('#^/v1/control/labs/([a-z0-9-]+)/(reset|mode)$#', $req->path, $m)) {
                $lab = $m[1];
                if ($m[2] === 'reset') {
                    $this->applySlots((array) ($body['slots'] ?? []));
                    foreach ($this->resetHooks as $hook) {
                        $hook($lab);
                    }
                    $this->generations[$lab] = ($this->generations[$lab] ?? 0) + 1;
                    if (in_array($body['mode'] ?? '', ['vulnerable', 'secure'], true)) {
                        $this->modes[$lab] = $body['mode'];
                    }
                    return Response::json(['ok' => true, 'lab' => $lab, 'mode' => $this->modes[$lab] ?? null]);
                }
                $mode = $body['mode'] ?? '';
                if (!in_array($mode, ['vulnerable', 'secure'], true)) {
                    return Response::json(['error' => 'mode must be vulnerable or secure'], 400);
                }
                if ($lab !== 'all' && !in_array($lab, $this->labs(), true)) {
                    return Response::json(['error' => 'unknown lab'], 404);
                }
                foreach ($lab === 'all' ? $this->labs() : [$lab] as $l) {
                    $this->modes[$l] = $mode;
                }
                return Response::json(['ok' => true, 'lab' => $lab, 'mode' => $mode]);
            }
        }
        return Response::json(['error' => 'not found'], 404);
    }

    public static function interfaceAddress(string $prefix): string
    {
        foreach (net_get_interfaces() ?: [] as $iface) {
            foreach ($iface['unicast'] ?? [] as $u) {
                $addr = $u['address'] ?? '';
                if (($u['family'] ?? 0) === 2 && str_starts_with($addr, $prefix . '.')) {
                    return $addr;
                }
            }
        }
        throw new \RuntimeException("no interface address in $prefix.0/24");
    }
}

final class SelfReport
{
    public static function status(string $pid = 'self'): array
    {
        $out = [];
        foreach (@file("/proc/$pid/status") ?: [] as $line) {
            [$k, $v] = array_pad(explode(':', $line, 2), 2, '');
            if (in_array($k, ['Uid', 'Gid', 'CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb', 'NoNewPrivs'], true)) {
                $out[$k] = trim($v);
            }
        }
        return $out;
    }

    public static function report(): array
    {
        $s = self::status();
        $empty = true;
        foreach (['CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb'] as $k) {
            if (hexdec($s[$k] ?? '1') != 0) {
                $empty = false;
            }
        }
        $ro = @file_put_contents('/.nexalink-rw-probe', '') === false;
        if (!$ro) {
            @unlink('/.nexalink-rw-probe');
        }
        $resolvers = [];
        foreach (@file('/etc/resolv.conf') ?: [] as $line) {
            if (str_starts_with($line, 'nameserver')) {
                $resolvers[] = trim(substr($line, 10));
            }
        }
        return ['uid' => posix_getuid(), 'gid' => posix_getgid(), 'groups' => posix_getgroups(), 'status' => $s,
            'capabilities_empty' => $empty, 'no_new_privs' => ($s['NoNewPrivs'] ?? '') === '1', 'root_read_only' => $ro,
            'resolvers' => $resolvers, 'pid' => getmypid(), 'pid1' => self::status('1')];
    }
}
