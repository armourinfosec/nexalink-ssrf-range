<?php
// SafeFetch: the one way NexaLink's secure PHP code sends a server-side request (PLAN §5.0, R1–R9; the Python and
// Node libraries apply the same rules to the same policy, docs/contracts.md §11).
//
// R1  one strict parser of our own (parse_url is never trusted): userinfo, backslashes, control characters and
//     whitespace, empty or percent-encoded hosts, non-canonical IPv4 literals, trailing dots, schemes and ports
//     outside the policy are refused; the request URL is rebuilt from the parts.
// R2  resolve once (dns_get_record A and AAAA; literal IPs as they are) and refuse when ANY address is denied.
// R3  classify with inet_pton and our own range table after unwrapping IPv4-in-IPv6 forms (mapped, compatible,
//     NAT64, 6to4, Teredo); only IPv4 (or its mapped form) inside allow_networks and outside deny_addresses passes.
// R4  pin: CURLOPT_RESOLVE host:port:ip, and CURLOPT_PREREQFUNCTION compares the connected address with the checked
//     one before any byte is sent.
// R5  CURLOPT_PROTOCOLS_STR and CURLOPT_REDIR_PROTOCOLS_STR are "http,https"; file_get_contents is never used.
// R6  CURLOPT_FOLLOWLOCATION off and a loop of our own: each Location through R1–R5, at most max_redirects, 303 (and
//     301/302 after POST) becomes GET, credentials and custom headers dropped when the origin changes.
// R7  connect and total timeouts, a body cap, content types per purpose. R8 one message: FetchRefused.
// R9  is the caller's: check a stored URL again at every use.
declare(strict_types=1);

namespace NexaLink;

final class FetchRefused extends \RuntimeException
{
    public const REASONS = ['scheme', 'parse', 'userinfo', 'host', 'resolve', 'address', 'port', 'redirect', 'limit',
        'type', 'network', 'status'];
    public string $reason;

    public function __construct(string $reason, public string $detail = '')
    {
        parent::__construct(SafeFetch::USER_MESSAGE);
        $this->reason = in_array($reason, self::REASONS, true) ? $reason : 'network';
    }

    public function __toString(): string
    {
        return SafeFetch::USER_MESSAGE;
    }
}

final class SafeFetch
{
    public const USER_MESSAGE = "We couldn't fetch that URL.";
    public const MAX_URL = 2048;
    public const USER_AGENT = 'NexaLink/2.14 (+https://nexalink.example/bot)';
    private const SAFE_HEADERS = ['accept', 'accept-language', 'user-agent', 'content-type'];
    private const HOP_BY_HOP = ['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailers',
        'transfer-encoding', 'upgrade', 'host', 'content-length', 'expect'];
    private const URL_RE = '~^([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)(/[^?#]*)?(?:\?([^#]*))?(?:#.*)?$~s';

    private static ?array $cached = null;

    // -- the policy -------------------------------------------------------------------------------------------------
    /** policy.json as an array, ${INET_NET} replaced (from $inetNet, the environment or 203.0.113). */
    public static function loadPolicy(?string $file = null, ?string $inetNet = null): array
    {
        if ($file === null && $inetNet === null && self::$cached !== null) {
            return self::$cached;
        }
        $candidates = $file !== null ? [$file] : [getenv('NEXALINK_POLICY') ?: '', '/opt/nexalink/policy.json',
            dirname(__DIR__) . '/policy.json'];
        foreach ($candidates as $candidate) {
            if ($candidate !== '' && is_file($candidate)) {
                $data = json_decode((string) file_get_contents($candidate), true, 32, JSON_THROW_ON_ERROR);
                $policy = self::policyFrom($data, $inetNet);
                if ($file === null && $inetNet === null) {
                    self::$cached = $policy;
                }
                return $policy;
            }
        }
        throw new \RuntimeException('destination policy not found (services/_shared/policy.json → /opt/nexalink/policy.json)');
    }

    /** A policy array from policy.json-shaped data (tests pass their own). */
    public static function policyFrom(array $data, ?string $inetNet = null): array
    {
        $net = $inetNet ?? (getenv('INET_NET') ?: '203.0.113');
        $expand = static fn($v): string => str_replace('${INET_NET}', $net, (string) $v);
        return [
            'schemes' => array_map(static fn($s) => strtolower((string) $s), $data['schemes'] ?? ['http', 'https']),
            'ports' => array_map('intval', $data['ports'] ?? [80, 443, 8080]),
            'allow_networks' => array_map($expand, $data['allow_networks'] ?? []),
            'deny_addresses' => array_map($expand, $data['deny_addresses'] ?? []),
            'max_redirects' => (int) ($data['max_redirects'] ?? 3),
            'connect_timeout_s' => (float) ($data['connect_timeout_s'] ?? 5),
            'total_timeout_s' => (float) ($data['total_timeout_s'] ?? 10),
            'max_bytes' => (int) ($data['max_bytes'] ?? 2097152),
            'content_types' => $data['content_types'] ?? [],
        ];
    }

    // -- R3: addresses ----------------------------------------------------------------------------------------------
    /** ['version' => 4|6, 'address' => string, 'wrapped' => null|'mapped'|'nat64'|'6to4'|'teredo'|'compatible'] */
    public static function unwrap(string $address): ?array
    {
        $text = explode('%', $address, 2)[0];
        $packed = @inet_pton($text);
        if ($packed === false || $text === '') {
            return null;
        }
        if (strlen($packed) === 4) {
            return ['version' => 4, 'address' => inet_ntop($packed), 'wrapped' => null];
        }
        $b = array_values(unpack('C16', $packed));
        $zero = static fn(int $from, int $to): bool => array_sum(array_slice($b, $from, $to - $from)) === 0;
        $quad = static fn(int $off, bool $invert = false): string => implode('.', array_map(
            static fn($x) => $invert ? ($x ^ 0xff) : $x, array_slice($b, $off, 4)));
        if ($zero(0, 10) && $b[10] === 0xff && $b[11] === 0xff) {
            return ['version' => 4, 'address' => $quad(12), 'wrapped' => 'mapped'];
        }
        if ($b[0] === 0x00 && $b[1] === 0x64 && $b[2] === 0xff && $b[3] === 0x9b && $zero(4, 12)) {
            return ['version' => 4, 'address' => $quad(12), 'wrapped' => 'nat64'];
        }
        if ($b[0] === 0x20 && $b[1] === 0x02) {
            return ['version' => 4, 'address' => $quad(2), 'wrapped' => '6to4'];
        }
        if ($b[0] === 0x20 && $b[1] === 0x01 && $b[2] === 0 && $b[3] === 0) {
            return ['version' => 4, 'address' => $quad(12, true), 'wrapped' => 'teredo'];
        }
        if ($zero(0, 12) && !($zero(12, 15) && $b[15] <= 1)) {
            return ['version' => 4, 'address' => $quad(12), 'wrapped' => 'compatible'];
        }
        return ['version' => 6, 'address' => inet_ntop($packed), 'wrapped' => null];
    }

    private static function inCidr(string $ip, string $cidr): bool
    {
        [$net, $bits] = array_pad(explode('/', $cidr, 2), 2, null);
        $a = @inet_pton($ip);
        $n = @inet_pton((string) $net);
        if ($a === false || $n === false || strlen($a) !== strlen($n)) {
            return false;
        }
        $bits = $bits === null ? strlen($a) * 8 : (int) $bits;
        $whole = intdiv($bits, 8);
        if (substr($a, 0, $whole) !== substr($n, 0, $whole)) {
            return false;
        }
        $rest = $bits % 8;
        if ($rest === 0) {
            return true;
        }
        $mask = (0xff << (8 - $rest)) & 0xff;
        return (ord($a[$whole]) & $mask) === (ord($n[$whole]) & $mask);
    }

    public static function allowsAddress(array $policy, string $address): bool
    {
        $ip = self::unwrap($address);
        if ($ip === null || $ip['version'] !== 4) {
            return false;
        }
        if ($ip['wrapped'] !== null && $ip['wrapped'] !== 'mapped') {
            return false;    // NAT64, 6to4, Teredo and IPv4-compatible are IPv6 destinations, whatever they carry
        }
        foreach ($policy['deny_addresses'] as $deny) {
            if (self::inCidr($ip['address'], $deny)) {
                return false;
            }
        }
        foreach ($policy['allow_networks'] as $allow) {
            if (self::inCidr($ip['address'], $allow)) {
                return true;
            }
        }
        return false;
    }

    public static function allowsContentType(array $policy, string $purpose, string $contentType): bool
    {
        $prefixes = $policy['content_types'][$purpose] ?? [];
        if (!$prefixes) {
            return true;
        }
        $value = strtolower(trim(explode(';', $contentType, 2)[0]));
        foreach ($prefixes as $p) {
            if (str_starts_with($value, $p)) {
                return true;
            }
        }
        return false;
    }

    // -- R1: one strict parser --------------------------------------------------------------------------------------
    private static function defaultPort(string $scheme): int
    {
        return $scheme === 'https' ? 443 : 80;
    }

    public static function parseUrl(string $url, array $policy): array
    {
        if ($url === '' || strlen($url) > self::MAX_URL) {
            throw new FetchRefused('parse', 'empty or too long');
        }
        for ($i = 0, $n = strlen($url); $i < $n; $i++) {
            $c = ord($url[$i]);
            if ($c < 0x21 || $c === 0x7f || $url[$i] === '\\') {
                throw new FetchRefused('parse', 'control character, whitespace or backslash');
            }
            if ($c > 0x7e) {
                throw new FetchRefused('parse', 'non-ASCII character');
            }
        }
        if (!preg_match(self::URL_RE, $url, $m, PREG_UNMATCHED_AS_NULL)) {
            $scheme = str_contains($url, ':') ? strtolower(explode(':', $url, 2)[0]) : '';
            if ($scheme !== '' && !in_array($scheme, $policy['schemes'], true) && preg_match('/^[a-z][a-z0-9+.-]*$/', $scheme)) {
                throw new FetchRefused('scheme', $scheme);
            }
            throw new FetchRefused('parse', 'not an absolute URL');
        }
        $scheme = strtolower($m[1]);
        if (!in_array($scheme, $policy['schemes'], true)) {
            throw new FetchRefused('scheme', $scheme);
        }
        $authority = (string) $m[2];
        if (str_contains($authority, '@')) {
            throw new FetchRefused('userinfo', 'credentials in the URL');
        }
        $isIp = false;
        if (str_starts_with($authority, '[')) {
            $end = strpos($authority, ']');
            if ($end === false) {
                throw new FetchRefused('parse', 'unterminated IPv6 literal');
            }
            $host = substr($authority, 1, $end - 1);
            $rest = substr($authority, $end + 1);
            if (str_contains($host, '%')) {
                throw new FetchRefused('host', 'zone identifier');
            }
            if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
                throw new FetchRefused('host', 'invalid IPv6 literal');
            }
            $host = inet_ntop(inet_pton($host));
            $isIp = true;
        } else {
            $colon = strpos($authority, ':');
            $host = strtolower($colon === false ? $authority : substr($authority, 0, $colon));
            $rest = $colon === false ? '' : substr($authority, $colon);
            if ($host === '') {
                throw new FetchRefused('host', 'empty host');
            }
            if (str_contains($host, '%')) {
                throw new FetchRefused('host', 'percent-encoded host');
            }
            if (str_ends_with($host, '.')) {
                throw new FetchRefused('host', 'trailing dot');
            }
            $labels = explode('.', $host);
            $numericish = static fn(string $l): bool => (bool) preg_match('/^(?:0x[0-9a-f]*|[0-9]+)$/', $l);
            if (count(array_filter($labels, $numericish)) === count($labels) || $numericish(end($labels))) {
                $canonical = count($labels) === 4;
                foreach ($labels as $l) {
                    if (!preg_match('/^(?:0|[1-9][0-9]{0,2})$/', $l) || (int) $l > 255) {
                        $canonical = false;
                    }
                }
                if (!$canonical) {
                    throw new FetchRefused('host', 'non-canonical IPv4 literal');
                }
                $isIp = true;
            } else {
                foreach ($labels as $l) {
                    if (!preg_match('/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/', $l)) {
                        throw new FetchRefused('host', 'invalid host name');
                    }
                }
                if (strlen($host) > 253) {
                    throw new FetchRefused('host', 'invalid host name');
                }
            }
        }
        if ($rest !== '') {
            if (!preg_match('/^:[1-9][0-9]{0,4}$/', $rest)) {
                throw new FetchRefused('port', 'invalid port');
            }
            $port = (int) substr($rest, 1);
        } else {
            $port = self::defaultPort($scheme);
        }
        if (!in_array($port, $policy['ports'], true) || $port <= 0 || $port > 65535) {
            throw new FetchRefused('port', (string) $port);
        }
        $hostForUrl = str_contains($host, ':') ? "[$host]" : $host;
        $hostHeader = $hostForUrl . ($port === self::defaultPort($scheme) ? '' : ":$port");
        $path = $m[3] ?? '/';
        $query = $m[4];
        return [
            'scheme' => $scheme, 'host' => $host, 'port' => $port, 'path' => $path, 'query' => $query, 'is_ip' => $isIp,
            'host_header' => $hostHeader, 'origin' => "$scheme://$host:$port",
            'url' => "$scheme://$hostHeader$path" . ($query === null ? '' : "?$query"),
        ];
    }

    // -- R2, R3 -----------------------------------------------------------------------------------------------------
    public static function resolve(array $parts, array $policy): string
    {
        if ($parts['is_ip']) {
            $addresses = [$parts['host']];
        } else {
            $addresses = [];
            foreach ([DNS_A => 'ip', DNS_AAAA => 'ipv6'] as $type => $field) {
                $records = @dns_get_record($parts['host'], $type);
                foreach (is_array($records) ? $records : [] as $r) {
                    if (isset($r[$field])) {
                        $addresses[] = $r[$field];
                    }
                }
            }
            $addresses = array_values(array_unique($addresses));
            sort($addresses);
            if (!$addresses) {
                throw new FetchRefused('resolve', $parts['host']);
            }
        }
        foreach ($addresses as $address) {
            if (!self::allowsAddress($policy, $address)) {
                throw new FetchRefused('address', $address);
            }
        }
        return self::unwrap($addresses[0])['address'];   // an IPv4-mapped answer connects as IPv4
    }

    /** R1–R3 without fetching: ['parts' => ..., 'ip' => the address a request would be pinned to]. */
    public static function checkUrl(string $url, ?array $policy = null): array
    {
        $pol = $policy !== null ? self::policyFrom($policy) : self::loadPolicy();
        $parts = self::parseUrl($url, $pol);
        return ['parts' => $parts, 'ip' => self::resolve($parts, $pol)];
    }

    // -- R4, R5, R7: one pinned request ---------------------------------------------------------------------------
    private static function oneHop(array $parts, string $ip, string $method, array $headers, ?string $body,
                                   array $policy, float $deadline): array
    {
        $remaining = $deadline - microtime(true);
        if ($remaining <= 0) {
            throw new FetchRefused('limit', 'total timeout');
        }
        // a name connects through CURLOPT_RESOLVE; a literal is replaced by the checked IPv4 address
        $target = $parts['is_ip']
            ? "{$parts['scheme']}://$ip:{$parts['port']}{$parts['path']}" . ($parts['query'] === null ? '' : "?{$parts['query']}")
            : $parts['url'];
        $send = [];
        $hasAgent = false;
        foreach ($headers as $k => $v) {
            if (in_array(strtolower((string) $k), self::HOP_BY_HOP, true)) {
                continue;
            }
            $hasAgent = $hasAgent || strtolower((string) $k) === 'user-agent';
            $send[] = "$k: $v";
        }
        if (!$hasAgent) {
            $send[] = 'User-Agent: ' . self::USER_AGENT;
        }
        $send[] = "Host: {$parts['host_header']}";
        $send[] = 'Expect:';
        $chunks = '';
        $size = 0;
        $tooLarge = false;
        $responseHeaders = [];
        $connectedOk = null;
        $c = curl_init();
        curl_setopt_array($c, [
            CURLOPT_URL => $target,
            CURLOPT_PROTOCOLS_STR => 'http,https',
            CURLOPT_REDIR_PROTOCOLS_STR => 'http,https',
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROXY => '',
            CURLOPT_NOPROXY => '*',
            CURLOPT_RESOLVE => $parts['is_ip'] ? [] : ["{$parts['host']}:{$parts['port']}:$ip"],
            CURLOPT_IPRESOLVE => CURL_IPRESOLVE_V4,
            CURLOPT_CONNECTTIMEOUT_MS => (int) (min($policy['connect_timeout_s'], $remaining) * 1000),
            CURLOPT_TIMEOUT_MS => max(1, (int) ($remaining * 1000)),
            CURLOPT_NOSIGNAL => true,
            CURLOPT_HTTPHEADER => $send,
            CURLOPT_PREREQFUNCTION => static function ($ch, string $primaryIp, string $localIp, int $primaryPort, int $localPort)
                use ($ip, $parts, &$connectedOk): int {
                $peer = str_starts_with($primaryIp, '::ffff:') ? substr($primaryIp, 7) : $primaryIp;
                $connectedOk = $peer === $ip && $primaryPort === $parts['port'];
                return $connectedOk ? CURL_PREREQFUNC_OK : CURL_PREREQFUNC_ABORT;
            },
            CURLOPT_HEADERFUNCTION => static function ($ch, string $line) use (&$responseHeaders): int {
                $text = rtrim($line, "\r\n");
                if (stripos($text, 'HTTP/') === 0) {
                    $responseHeaders = [];
                } elseif (str_contains($text, ':')) {
                    [$k, $v] = explode(':', $text, 2);
                    $responseHeaders[strtolower(trim($k))] = trim($v);
                }
                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION => static function ($ch, string $data) use (&$chunks, &$size, &$tooLarge, $policy): int {
                $size += strlen($data);
                if ($size > $policy['max_bytes']) {
                    $tooLarge = true;
                    return 0;          // aborts the transfer (CURLE_WRITE_ERROR)
                }
                $chunks .= $data;
                return strlen($data);
            },
        ]);
        if ($method === 'HEAD') {
            curl_setopt($c, CURLOPT_NOBODY, true);
        } elseif ($method === 'POST' && $body !== null) {
            curl_setopt($c, CURLOPT_POSTFIELDS, $body);
        } else {
            if ($method !== 'GET') {
                curl_setopt($c, CURLOPT_CUSTOMREQUEST, $method);
            }
            if ($body !== null) {
                curl_setopt($c, CURLOPT_POSTFIELDS, $body);
            }
        }
        curl_exec($c);
        $errno = curl_errno($c);
        $status = (int) curl_getinfo($c, CURLINFO_RESPONSE_CODE);
        $primary = (string) curl_getinfo($c, CURLINFO_PRIMARY_IP);
        $error = curl_error($c);
        curl_close($c);
        if ($tooLarge) {
            throw new FetchRefused('limit', 'body too large');
        }
        if ($connectedOk === false) {
            throw new FetchRefused('address', "connected to $primary, not $ip");
        }
        if ($errno !== 0) {
            $reason = match ($errno) {
                CURLE_OPERATION_TIMEDOUT => 'limit',
                CURLE_UNSUPPORTED_PROTOCOL => 'scheme',
                default => 'network',
            };
            throw new FetchRefused($reason, "curl $errno: $error");
        }
        return ['status' => $status, 'headers' => $responseHeaders, 'body' => $chunks,
            'connected' => str_starts_with($primary, '::ffff:') ? substr($primary, 7) : $primary];
    }

    private static function removeDotSegments(string $path): string
    {
        $out = [];
        $segments = explode('/', $path);
        foreach ($segments as $i => $seg) {
            if ($seg === '..') {
                if (count($out) > 1) {
                    array_pop($out);
                }
                if ($i === count($segments) - 1) {
                    $out[] = '';
                }
            } elseif ($seg === '.') {
                if ($i === count($segments) - 1) {
                    $out[] = '';
                }
            } else {
                $out[] = $seg;
            }
        }
        $joined = implode('/', $out);
        return str_starts_with($joined, '/') ? $joined : "/$joined";
    }

    /** A Location against the current URL: absolute ones are parsed as they are (R1 sees the raw string). */
    public static function joinLocation(array $parts, string $location): string
    {
        if (preg_match('~^[A-Za-z][A-Za-z0-9+.-]*:~', $location)) {
            return $location;
        }
        if (str_starts_with($location, '//')) {
            return "{$parts['scheme']}:$location";
        }
        if (preg_match('/[\x00-\x20\x7f-\xff\\\\]/', $location)) {
            throw new FetchRefused('parse', 'unsafe relative Location');
        }
        $base = "{$parts['scheme']}://{$parts['host_header']}";
        $fragmentless = explode('#', $location, 2)[0];
        if ($fragmentless === '') {
            return $parts['url'];
        }
        if (str_starts_with($fragmentless, '?')) {
            return $base . $parts['path'] . $fragmentless;
        }
        [$path, $query] = array_pad(explode('?', $fragmentless, 2), 2, null);
        if (!str_starts_with($path, '/')) {
            $dir = substr($parts['path'], 0, (int) strrpos($parts['path'], '/') + 1);
            $path = $dir . $path;
        }
        return $base . self::removeDotSegments($path) . ($query === null ? '' : "?$query");
    }

    private static function record(?object $ctx, array $fields): void
    {
        if ($ctx !== null && method_exists($ctx, 'record')) {
            $ctx->record($fields);
        }
    }

    /**
     * Fetch $url under the destination policy.
     * @return array{status:int, headers:array, body:string, url:string, redirects:array, connected:string}
     * @throws FetchRefused for every refusal and failure
     */
    public static function fetch(string $url, string $method = 'GET', array $headers = [], ?string $body = null,
                                 string $purpose = 'generic', ?array $policy = null, ?object $ctx = null,
                                 bool $followRedirects = true): array
    {
        $pol = $policy !== null ? self::policyFrom($policy) : self::loadPolicy();
        $current = $url;
        try {
            $method = strtoupper($method);
            if (!preg_match('/^[A-Z]{3,10}$/', $method)) {
                throw new FetchRefused('parse', 'method');
            }
            foreach ($headers as $k => $v) {
                if (preg_match('/[\r\n]/', $k . $v)) {
                    throw new FetchRefused('parse', 'CR/LF in a header');
                }
            }
            $deadline = microtime(true) + $pol['total_timeout_s'];
            $redirects = [];
            $origin = null;
            while (true) {
                $parts = self::parseUrl($current, $pol);                        // R1
                $ip = self::resolve($parts, $pol);                              // R2, R3
                if ($origin !== null && $parts['origin'] !== $origin) {         // R6: a new origin gets no credentials
                    $headers = array_filter($headers, static fn($k) => in_array(strtolower((string) $k), self::SAFE_HEADERS, true),
                        ARRAY_FILTER_USE_KEY);
                }
                $origin = $parts['origin'];
                $hop = self::oneHop($parts, $ip, $method, $headers, $body, $pol, $deadline);   // R4, R5, R7
                self::record($ctx, ['client' => 'safe_fetch', 'url' => substr($parts['url'], 0, 512), 'host' => $parts['host'],
                    'port' => $parts['port'], 'connected' => $hop['connected'], 'connected_port' => $parts['port'],
                    'status' => $hop['status']]);
                $location = $hop['headers']['location'] ?? null;
                if ($followRedirects && in_array($hop['status'], [301, 302, 303, 307, 308], true) && $location !== null && $location !== '') {
                    if (count($redirects) >= $pol['max_redirects']) {
                        throw new FetchRefused('redirect', 'too many redirects');
                    }
                    $next = self::joinLocation($parts, $location);
                    $redirects[] = $next;
                    if ($hop['status'] === 303 || (in_array($hop['status'], [301, 302], true) && $method === 'POST')) {
                        if ($method !== 'HEAD') {
                            $method = 'GET';
                            $body = null;
                            $headers = array_filter($headers, static fn($k) => strtolower((string) $k) !== 'content-type',
                                ARRAY_FILTER_USE_KEY);
                        }
                    }
                    $current = $next;
                    continue;
                }
                $type = $hop['headers']['content-type'] ?? '';
                if ($hop['status'] >= 200 && $hop['status'] < 300 && !self::allowsContentType($pol, $purpose, $type)) {
                    throw new FetchRefused('type', $type);
                }
                return ['status' => $hop['status'], 'headers' => $hop['headers'], 'body' => $hop['body'],
                    'url' => $parts['url'], 'redirects' => $redirects, 'connected' => $hop['connected']];
            }
        } catch (FetchRefused $e) {
            self::record($ctx, ['client' => 'safe_fetch', 'url' => substr($current, 0, 512), 'connected' => null,
                'error' => "refused:{$e->reason}", 'refused' => $e->reason, 'detail' => substr($e->detail, 0, 200)]);
            throw $e;
        }
    }
}
