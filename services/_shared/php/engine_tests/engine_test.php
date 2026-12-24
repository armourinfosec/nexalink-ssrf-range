<?php
// Engine behaviour the media labs rely on, re-checked in the pinned PHP image (PLAN §2.9, §8). Run with no network
// (loopback only): php /opt/nexalink/lib/engine_tests/engine_test.php. Prints one line per test and
// "RESULT: passed=N failed=M skipped=0".
declare(strict_types=1);

$router = '/tmp/engine_router.php';
file_put_contents($router, '<?php
if (str_starts_with($_SERVER["REQUEST_URI"], "/redirect")) {
    header("Location: " . $_GET["to"], true, 302);
    return true;
}
header("Content-Type: text/plain");
echo $_SERVER["REQUEST_METHOD"] . " " . $_SERVER["REQUEST_URI"] . " via loopback listener\n";
return true;');
$port = 18000 + random_int(0, 999);
$proc = proc_open(['php', '-S', "127.0.0.1:$port", $router], [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
$raw = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
$rawPort = (int) substr(stream_socket_get_name($raw, false), strrpos(stream_socket_get_name($raw, false), ':') + 1);
for ($i = 0; $i < 50; $i++) {
    if (@fsockopen('127.0.0.1', $port, $e, $s, 0.1)) { break; }
    usleep(100000);
}

$passed = 0; $failed = 0;
function check(string $name, callable $fn): void {
    global $passed, $failed;
    try {
        $fn();
        $passed++;
        echo "ok - $name\n";
    } catch (Throwable $e) {
        $failed++;
        echo "FAIL - $name: " . $e->getMessage() . "\n";
    }
}
function expect(bool $cond, string $msg = 'expectation failed'): void {
    if (!$cond) { throw new RuntimeException($msg); }
}
function curl_get(string $url, array $opts = []): array {
    $c = curl_init($url);
    curl_setopt_array($c, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 3, CURLOPT_NOPROXY => '*'] + $opts);
    $body = curl_exec($c);
    $info = ['body' => $body, 'errno' => curl_errno($c), 'ip' => curl_getinfo($c, CURLINFO_PRIMARY_IP)];
    curl_close($c);
    return $info;
}
function raw_accept($raw): string {
    $conn = @stream_socket_accept($raw, 2);
    if (!$conn) { return ''; }
    stream_set_timeout($conn, 1);
    $data = '';
    while (!feof($conn)) {
        $chunk = fread($conn, 4096);
        if ($chunk === '' || $chunk === false) { break; }
        $data .= $chunk;
        if (str_contains($data, 'QUIT')) { break; }
    }
    fclose($conn);
    return $data;
}

check('PHP and libcurl versions are pinned', function () {
    expect(PHP_VERSION === '8.4.29', PHP_VERSION);
    expect(curl_version()['version'] === '8.14.1', curl_version()['version']);
    expect(in_array('gopher', curl_version()['protocols'], true) && in_array('dict', curl_version()['protocols'], true));
});

check('parse_url finds no host in http:/host, libcurl connects to it', function () use ($port) {
    $u = "http:/127.0.0.1:$port/single";
    expect(!isset(parse_url($u)['host']), 'parse_url found a host');
    $r = curl_get($u);
    expect(str_starts_with((string) $r['body'], 'GET /single via') && $r['ip'] === '127.0.0.1', (string) $r['body']);
});

check('parse_url keeps numeric hosts as written; curl and file_get_contents connect to loopback', function () use ($port) {
    foreach (['2130706433', '0177.0.0.1', '0x7f000001'] as $form) {
        expect(parse_url("http://$form:$port/")['host'] === $form, $form);
        expect(filter_var($form, FILTER_VALIDATE_IP) === false, "filter_var accepted $form");
        $r = curl_get("http://$form:$port/n");
        expect(str_starts_with((string) $r['body'], 'GET /n via') && $r['ip'] === '127.0.0.1', "$form via curl");
    }
    $body = @file_get_contents("http://2130706433:$port/fgc");
    expect(is_string($body) && str_starts_with($body, 'GET /fgc via'), 'file_get_contents');
});

check('a string-prefix allowlist passes userinfo, and curl connects to the host after the @', function () use ($port) {
    $u = "http://cdn.brightpixel.example@127.0.0.1:$port/prefix";
    expect(str_starts_with($u, 'http://cdn.brightpixel.example'));
    $r = curl_get($u);
    expect(str_starts_with((string) $r['body'], 'GET /prefix via') && $r['ip'] === '127.0.0.1', (string) $r['body']);
});

check('filter_var on IP literals catches private dotted quads only', function () {
    $flags = FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE;
    expect(filter_var('172.31.93.30', FILTER_VALIDATE_IP, $flags) === false);
    expect(filter_var('169.254.169.254', FILTER_VALIDATE_IP, $flags) === false);
    expect(filter_var('127.0.0.1', FILTER_VALIDATE_IP, $flags) === false);
    // the simulated internet (TEST-NET-3) passes: PHP does not count documentation blocks as reserved
    expect(filter_var('203.0.113.10', FILTER_VALIDATE_IP, $flags) === '203.0.113.10');
});

check('curl follows a 302 to gopher only when the redirect protocols are widened and the list is left at default', function () use ($port, $raw, $rawPort) {
    $gopher = "gopher://127.0.0.1:$rawPort/_SET%20x%201%0D%0AQUIT%0D%0A";
    $redirect = "http://127.0.0.1:$port/redirect?to=" . rawurlencode($gopher);
    $r = curl_get($redirect, [CURLOPT_FOLLOWLOCATION => true]);
    expect($r['errno'] !== 0, 'followed with the default redirect protocols');
    $r = curl_get($redirect, [CURLOPT_FOLLOWLOCATION => true, CURLOPT_PROTOCOLS_STR => 'http,https', CURLOPT_REDIR_PROTOCOLS_STR => 'all']);
    expect($r['errno'] !== 0, 'followed with CURLOPT_PROTOCOLS_STR http,https');
    $tmp = tempnam('/tmp', 'raw');
    $pid = pcntl_fork();
    if ($pid === 0) {
        file_put_contents($tmp, raw_accept($raw));
        exit(0);
    }
    curl_get($redirect, [CURLOPT_FOLLOWLOCATION => true, CURLOPT_REDIR_PROTOCOLS_STR => 'all']);
    pcntl_waitpid($pid, $status);
    $data = (string) file_get_contents($tmp);
    unlink($tmp);
    expect(str_starts_with($data, "SET x 1\r\n"), 'gopher bytes: ' . json_encode($data));
});

check('curl_exec reads file: URLs', function () {
    $r = curl_get('file:///etc/hostname');
    expect(is_string($r['body']) && $r['body'] !== '');
});

echo "RESULT: passed=$passed failed=$failed skipped=0\n";
proc_terminate($proc);
exit($failed ? 1 : 0);
