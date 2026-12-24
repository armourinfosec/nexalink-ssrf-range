<?php
// Isolation probe for the PHP worker (see services/_shared/python/nexalink_common/probe.py for the format).
declare(strict_types=1);

const TIMEOUT = 2.0;

function tcp(string $host, int $port): array
{
    $target = str_contains($host, ':') ? "tcp://[$host]:$port" : "tcp://$host:$port";
    $s = @stream_socket_client($target, $errno, $errstr, TIMEOUT);
    if ($s !== false) {
        fclose($s);
        return ['result' => 'connected'];
    }
    return match (true) {
        $errno === 111 => ['result' => 'refused'],
        $errno === 110 || str_contains(strtolower($errstr), 'timed out') => ['result' => 'timeout'],
        in_array($errno, [101, 113, 99, 97], true) => ['result' => 'unreachable', 'errno' => $errno],
        default => ['result' => 'error', 'errno' => $errno, 'detail' => $errstr],
    };
}

function dns(string $name): array
{
    $a = @gethostbynamel($name);
    $aaaa = @dns_get_record($name, DNS_AAAA) ?: [];
    if (!$a && !$aaaa) {
        return ['result' => 'failed'];
    }
    return ['result' => 'resolved', 'addresses' => array_merge($a ?: [], array_column($aaaa, 'ipv6'))];
}

function http(string $url): array
{
    $ch = curl_init($url);
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 2, CURLOPT_CONNECTTIMEOUT => 2,
        CURLOPT_NOPROXY => '*']);
    $body = curl_exec($ch);
    if ($body === false) {
        return ['result' => 'failed', 'detail' => curl_error($ch)];
    }
    return ['result' => 'status', 'status' => curl_getinfo($ch, CURLINFO_RESPONSE_CODE), 'body' => substr((string) $body, 0, 200)];
}

foreach (array_slice($argv, 1) as $target) {
    [$kind, $rest] = explode(':', $target, 2) + [1 => ''];
    if ($kind === 'tcp') {
        $j = strrpos($rest, ':');
        $out = tcp(trim(substr($rest, 0, $j), '[]'), (int) substr($rest, $j + 1));
    } elseif ($kind === 'dns') {
        $out = dns($rest);
    } elseif ($kind === 'http') {
        $out = http($rest);
    } else {
        $out = ['result' => 'error', 'detail' => 'unknown probe kind'];
    }
    echo json_encode(['target' => $target] + $out, JSON_UNESCAPED_SLASHES), "\n";
}
