<?php
// A minimal HTTP/1.1 server for the NexaLink PHP worker (one request at a time per process, Connection: close).
declare(strict_types=1);

namespace NexaLink;

final class Request
{
    public string $method = 'GET';
    public string $target = '/';
    public string $path = '/';
    public array $query = [];
    public array $headers = [];
    public string $body = '';
    public string $clientIp = '';

    public function header(string $name, string $default = ''): string
    {
        return $this->headers[strtolower($name)] ?? $default;
    }

    public function json(): ?array
    {
        if ($this->body === '') {
            return [];
        }
        $data = json_decode($this->body, true);
        return is_array($data) ? $data : null;
    }
}

final class Response
{
    public function __construct(public int $status = 200, public string $body = '', public array $headers = [])
    {
    }

    public static function json(mixed $data, int $status = 200): self
    {
        return new self($status, json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE) ?: '{}', ['Content-Type' => 'application/json']);
    }

    public static function text(string $text, int $status = 200, string $type = 'text/plain; charset=utf-8'): self
    {
        return new self($status, $text, ['Content-Type' => $type]);
    }
}

final class Http
{
    private const REASONS = [200 => 'OK', 201 => 'Created', 204 => 'No Content', 400 => 'Bad Request', 401 => 'Unauthorized',
        403 => 'Forbidden', 404 => 'Not Found', 405 => 'Method Not Allowed', 413 => 'Payload Too Large',
        422 => 'Unprocessable Entity', 500 => 'Internal Server Error', 502 => 'Bad Gateway', 503 => 'Service Unavailable',
        504 => 'Gateway Timeout'];

    /** @return resource */
    public static function listen(string $address)
    {
        $server = @stream_socket_server('tcp://' . $address, $errno, $errstr);
        if ($server === false) {
            throw new \RuntimeException("cannot listen on $address: $errstr");
        }
        return $server;
    }

    /** Serve the given listening sockets; $onIdle runs between requests (and every second). */
    public static function loop(array $servers, callable $handler, ?callable $onIdle = null, array $extra = []): void
    {
        while (true) {
            $read = array_merge($servers, $extra);
            $write = $except = null;
            $n = @stream_select($read, $write, $except, 1);
            if ($onIdle !== null) {
                $onIdle($read);
            }
            if (!$n) {
                continue;
            }
            foreach ($read as $sock) {
                if (!in_array($sock, $servers, true)) {
                    continue;
                }
                $conn = @stream_socket_accept($sock, 1, $peer);
                if ($conn === false) {
                    continue;
                }
                self::serveOne($conn, (string) $peer, $handler);
            }
        }
    }

    private static function serveOne($conn, string $peer, callable $handler): void
    {
        stream_set_timeout($conn, 10);
        $head = '';
        while (!str_contains($head, "\r\n\r\n") && strlen($head) < 65536) {
            $chunk = fread($conn, 8192);
            if ($chunk === '' || $chunk === false) {
                break;
            }
            $head .= $chunk;
        }
        [$headerPart, $rest] = array_pad(explode("\r\n\r\n", $head, 2), 2, '');
        $lines = explode("\r\n", $headerPart);
        $req = new Request();
        $parts = explode(' ', array_shift($lines) ?? '');
        $req->method = strtoupper($parts[0] ?? 'GET');
        $req->target = $parts[1] ?? '/';
        $q = strpos($req->target, '?');
        $req->path = $q === false ? $req->target : substr($req->target, 0, $q);
        if ($q !== false) {
            parse_str(substr($req->target, $q + 1), $req->query);
        }
        foreach ($lines as $line) {
            $c = strpos($line, ':');
            if ($c !== false) {
                $req->headers[strtolower(trim(substr($line, 0, $c)))] = trim(substr($line, $c + 1));
            }
        }
        $length = (int) ($req->headers['content-length'] ?? 0);
        if ($length > 4 * 1024 * 1024) {
            self::write($conn, new Response(413, '{"error":"request too large"}', ['Content-Type' => 'application/json']));
            return;
        }
        $body = $rest;
        while (strlen($body) < $length) {
            $chunk = fread($conn, $length - strlen($body));
            if ($chunk === '' || $chunk === false) {
                break;
            }
            $body .= $chunk;
        }
        $req->body = $body;
        $ip = $peer;
        if (str_starts_with($ip, '[')) {
            $ip = substr($ip, 1, (int) strpos($ip, ']') - 1);
        } elseif (substr_count($ip, ':') === 1) {
            $ip = explode(':', $ip)[0];
        }
        $req->clientIp = str_starts_with($ip, '::ffff:') ? substr($ip, 7) : $ip;
        try {
            $resp = $handler($req);
        } catch (\Throwable $e) {
            fwrite(STDERR, 'media: ' . $e . "\n");
            $resp = Response::json(['error' => 'internal error'], 500);
        }
        self::write($conn, $resp, $req->method === 'HEAD');
    }

    private static function write($conn, Response $resp, bool $head = false): void
    {
        $headers = $resp->headers + ['Content-Type' => 'application/octet-stream'];
        $out = sprintf("HTTP/1.1 %d %s\r\n", $resp->status, self::REASONS[$resp->status] ?? 'OK');
        foreach ($headers as $k => $v) {
            $out .= "$k: $v\r\n";
        }
        $out .= 'Content-Length: ' . strlen($resp->body) . "\r\nConnection: close\r\nServer: nginx\r\n\r\n";
        @fwrite($conn, $out . ($head ? '' : $resp->body));
        @fclose($conn);
    }
}
