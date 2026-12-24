<?php
// NexaLink media service: avatars and logos by URL, the image proxy, digest e-mails and the media SOAP back ends
// (PHP 8.4: ext-curl on libcurl, file_get_contents, parse_url, filter_var).
//
// One serving process handles the RPC port, so jobs run one at a time. A forked child serves the loopback-only
// console (127.0.0.1 and ::1 :8081) and gets its values from the parent over a socket pair.
declare(strict_types=1);

require '/opt/nexalink/lib/Http.php';
require '/opt/nexalink/lib/Worker.php';
require '/opt/nexalink/lib/SafeFetch.php';
require '/opt/nexalink/lib/Clients.php';
foreach (glob(__DIR__ . '/*.php') as $file) {
    if (basename($file) !== 'server.php') {
        require_once $file;
    }
}

use NexaLink\Http;
use NexaLink\Worker;

$worker = new Worker('media', 'php', ['php' => PHP_VERSION, 'libcurl' => curl_version()['version']], 'optional');
foreach (glob(__DIR__ . '/Ops/*.php') as $file) {
    $register = require $file;
    if (is_callable($register)) {
        $register($worker);
    }
}

[$parentEnd, $childEnd] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
$pid = pcntl_fork();
if ($pid === -1) {
    fwrite(STDERR, "media: cannot fork the console\n");
    exit(1);
}
if ($pid === 0) {
    // Console child: no secrets needed; reads slot updates from the parent.
    fclose($parentEnd);
    $worker->secrets = [];
    $console = new \NexaLink\Media\Console();
    $servers = [Http::listen('127.0.0.1:8081')];
    try {
        $servers[] = Http::listen('[::1]:8081');
    } catch (\RuntimeException $e) {
        fwrite(STDERR, $e->getMessage() . "\n");
    }
    $buffer = '';
    Http::loop($servers, fn ($req) => $console->handle($req), function (array $ready) use ($childEnd, &$buffer, $console) {
        if (!in_array($childEnd, $ready, true)) {
            return;
        }
        $chunk = fread($childEnd, 65536);
        if ($chunk === '' || $chunk === false) {
            exit(0);
        }
        $buffer .= $chunk;
        while (($nl = strpos($buffer, "\n")) !== false) {
            $line = substr($buffer, 0, $nl);
            $buffer = substr($buffer, $nl + 1);
            $console->apply((array) json_decode($line, true));
        }
    }, [$childEnd]);
    exit(0);
}
fclose($childEnd);
$worker->seedHooks[] = function (array $slots) use ($parentEnd) {
    fwrite($parentEnd, json_encode($slots) . "\n");
};
$host = Worker::interfaceAddress(getenv('APP_NET') ?: '172.31.92');
$server = Http::listen("$host:7000");
fwrite(STDOUT, "media: RPC on $host:7000, " . count($worker->ops) . " operations\n");
Http::loop([$server], fn ($req) => $worker->handle($req));
