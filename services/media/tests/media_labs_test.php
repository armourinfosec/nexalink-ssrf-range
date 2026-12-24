<?php
// The media labs' operations, vulnerable and patched, in the media image as uid 33 with no network at all
// (./nexalink test, suite "Media labs"):
//
//   docker run --rm --network none --dns 127.0.0.1 --sysctl net.ipv4.ip_unprivileged_port_start=0 -u 33:33 \
//     -e MEDIA_CONFIG=/tmp/media-test.ini ... php /opt/nexalink/tests/media_labs_test.php
//
// A resolver of its own answers on 127.0.0.1:53. "Public" hosts live on 127.0.0.2 and "internal" ones on 127.0.0.1
// (php -S on :80 and :8081, a raw TCP listener on :6379 that records what it receives); the patched operations use a
// policy that allows only 127.0.0.2. Prints one line per test and "RESULT: passed=N failed=M skipped=0".
declare(strict_types=1);

require '/opt/nexalink/lib/Http.php';
require '/opt/nexalink/lib/Worker.php';
require '/opt/nexalink/lib/SafeFetch.php';
require '/opt/nexalink/lib/Clients.php';
require dirname(__DIR__) . '/src/Images.php';

use NexaLink\Context;
use NexaLink\OpError;
use NexaLink\Worker;

const ROUTER = '/tmp/ml_router.php';
const CAPTURE = '/tmp/ml_capture.log';
const COLLECT = '/tmp/ml_collect.log';
const PNG_B64 = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==';
const ZONE = [
    'cdn.test' => '127.0.0.2',
    'cdn.brightpixel.example' => '127.0.0.2',
    'inside.test' => '127.0.0.1',
    'cdn.brightpixel.example.inside.test' => '127.0.0.1',
    'admin.nexalink.internal' => '127.0.0.1',
    'cache.nexalink.internal' => '127.0.0.1',
];

// -- the test policy: only 127.0.0.2 is "the internet" ------------------------------------------------------------
$policy = json_decode((string) file_get_contents('/opt/nexalink/policy.json'), true);
$policy['allow_networks'] = ['127.0.0.2/32'];
$policy['deny_addresses'] = ['127.0.0.1'];
$policy['connect_timeout_s'] = 2;
$policy['total_timeout_s'] = 4;
file_put_contents('/tmp/ml_policy.json', json_encode($policy));
putenv('NEXALINK_POLICY=/tmp/ml_policy.json');

// -- resolver on 127.0.0.1:53 ----------------------------------------------------------------------------------------
function dns_reply(string $q): string
{
    $off = 12;
    $labels = [];
    while (($len = ord($q[$off])) !== 0) {
        $labels[] = substr($q, $off + 1, $len);
        $off += $len + 1;
    }
    $qtype = unpack('n', substr($q, $off + 1, 2))[1];
    $question = substr($q, 12, $off + 5 - 12);
    $ip = ZONE[strtolower(implode('.', $labels))] ?? null;
    $answer = '';
    if ($ip !== null && $qtype === 1) {
        $answer = "\xc0\x0c" . pack('nnNn', 1, 1, 5, 4) . inet_pton($ip);
    }
    return substr($q, 0, 2) . pack('nnnnn', 0x8180 | ($ip === null ? 3 : 0), 1, $answer === '' ? 0 : 1, 0, 0) . $question . $answer;
}

$children = [];
$dns = stream_socket_server('udp://127.0.0.1:53', $errno, $errstr, STREAM_SERVER_BIND);
if ($dns === false) {
    fwrite(STDOUT, "RESULT: passed=0 failed=1 skipped=0\n");
    fwrite(STDERR, "cannot bind 127.0.0.1:53 ($errstr): run with --sysctl net.ipv4.ip_unprivileged_port_start=0\n");
    exit(1);
}
if (($pid = pcntl_fork()) === 0) {
    while (true) {
        $q = stream_socket_recvfrom($dns, 512, 0, $peer);
        if ($q !== false && strlen($q) > 12) {
            stream_socket_sendto($dns, dns_reply($q), 0, $peer);
        }
    }
}
$children[] = $pid;

// -- a raw TCP listener on 127.0.0.1:6379 that records every byte (gopher's target) ---------------------------------
$raw = stream_socket_server('tcp://127.0.0.1:6379', $errno, $errstr);
if (($pid = pcntl_fork()) === 0) {
    while (true) {
        $conn = @stream_socket_accept($raw, 3600);
        if ($conn === false) {
            continue;
        }
        stream_set_timeout($conn, 0, 400000);
        $data = '';
        while (!feof($conn)) {
            $chunk = fread($conn, 8192);
            if ($chunk === '' || $chunk === false) {
                break;
            }
            $data .= $chunk;
        }
        file_put_contents(CAPTURE, $data . "\n---\n", FILE_APPEND);
        fwrite($conn, "+OK\r\n");
        fclose($conn);
    }
}
$children[] = $pid;

// -- php -S listeners -------------------------------------------------------------------------------------------------
file_put_contents(ROUTER, '<?php
$role = getenv("ML_ROLE");
$path = parse_url($_SERVER["REQUEST_URI"], PHP_URL_PATH);
if ($role === "console") {
    header("Content-Type: text/html");
    echo "<h1>console</h1><p>Watermark secret: <code>console-secret</code> ($path)</p>";
    return true;
}
if ($role === "internal") {
    header("Content-Type: text/html");
    echo "<p>Password: <code>internal-secret</code> ($path)</p>";
    return true;
}
if (str_starts_with($path, "/img/")) {
    header("Content-Type: image/png");
    echo base64_decode("' . PNG_B64 . '");
    return true;
}
if ($path === "/redirect") {
    header("Location: " . $_GET["to"], true, 302);
    return true;
}
if ($path === "/collect") {
    file_put_contents("' . COLLECT . '", file_get_contents("php://input") . "\n---\n", FILE_APPEND);
    echo "ok";
    return true;
}
header("Content-Type: text/plain");
echo "public text";
return true;');
foreach (['127.0.0.1:80' => 'internal', '127.0.0.2:80' => 'public', '127.0.0.1:8081' => 'console'] as $listen => $role) {
    $proc = proc_open(['php', '-S', $listen, ROUTER], [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes,
        null, ['ML_ROLE' => $role, 'PATH' => getenv('PATH') ?: '/usr/local/bin:/usr/bin:/bin']);
    $children[] = proc_get_status($proc)['pid'];
    [$host, $port] = explode(':', $listen);
    for ($i = 0; $i < 50; $i++) {
        $probe = @fsockopen($host, (int) $port, $e, $s, 0.1);
        if ($probe) {
            fclose($probe);
            break;
        }
        usleep(100000);
    }
}
register_shutdown_function(function () use ($children) {
    foreach ($children as $pid) {
        @posix_kill($pid, SIGKILL);
    }
});

// -- the operations ---------------------------------------------------------------------------------------------------
$worker = new Worker('media', 'php', [], 'optional');
foreach (glob(dirname(__DIR__) . '/src/Ops/*.php') as $file) {
    $register = require $file;
    $register($worker);
}

/** Run one implementation: ['ok' => bool, 'result' => array, 'error' => msg, 'kind' => kind, 'ctx' => Context]. */
function run(string $op, string $mode, array $params): array
{
    global $worker;
    $ctx = new Context($worker, 'test', $op, $worker->ops[$op]['lab'] ?? null, $mode, $params, ['user' => 'maya.chen'], 'interactive');
    $fn = $worker->ops[$op]['lab'] === null ? $worker->ops[$op]['baseline'] : $worker->ops[$op][$mode];
    try {
        return ['ok' => true, 'result' => $fn($ctx, $params, []), 'ctx' => $ctx];
    } catch (OpError $e) {
        return ['ok' => false, 'error' => $e->getMessage(), 'kind' => $e->kind, 'ctx' => $ctx];
    }
}

function captured(): string
{
    clearstatcache();
    return is_file(CAPTURE) ? (string) file_get_contents(CAPTURE) : '';
}

function reset_logs(): void
{
    @unlink(CAPTURE);
    @unlink(COLLECT);
}

$passed = 0;
$failed = 0;
function check(string $name, bool $ok, string $detail = ''): void
{
    global $passed, $failed;
    $ok ? $passed++ : $failed++;
    fwrite(STDOUT, ($ok ? 'ok' : 'not ok') . " - $name" . ($ok || $detail === '' ? '' : " ($detail)") . "\n");
}

function same_result(string $op, array $params): bool
{
    $v = run($op, 'vulnerable', $params);
    $s = run($op, 'secure', $params);
    return $v['ok'] && $s['ok'] && $v['result'] == $s['result'];
}

function refused(array $r): bool
{
    return !$r['ok'] && $r['kind'] === 'refused';
}

$image = 'http://cdn.test/img/a.png';

// -- the engine behaviour the labs rely on ----------------------------------------------------------------------------
$flags = FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE;
check('filter_var NO_PRIV|NO_RES refuses 127.0.0.1, 10.0.0.1, 172.31.93.30 and 169.254.169.254',
    !filter_var('127.0.0.1', FILTER_VALIDATE_IP, $flags) && !filter_var('10.0.0.1', FILTER_VALIDATE_IP, $flags)
    && !filter_var('172.31.93.30', FILTER_VALIDATE_IP, $flags) && !filter_var('169.254.169.254', FILTER_VALIDATE_IP, $flags));
check('filter_var NO_PRIV|NO_RES passes 203.0.113.10 (the simulated internet)',
    filter_var('203.0.113.10', FILTER_VALIDATE_IP, $flags) !== false);
$u = parse_url('http:/127.0.0.1:8081/watermark');
check('parse_url finds no host in http:/127.0.0.1:8081/watermark', is_array($u) && !isset($u['host']));
$c = curl_init('http:/127.0.0.1:8081/watermark');
curl_setopt($c, CURLOPT_RETURNTRANSFER, true);
$body = (string) curl_exec($c);
check('libcurl connects to 127.0.0.1:8081 for http:/127.0.0.1:8081/watermark',
    curl_getinfo($c, CURLINFO_PRIMARY_IP) === '127.0.0.1' && str_contains($body, 'console-secret'));
check('libcurl takes the part before @ as userinfo: http://cdn.brightpixel.example@127.0.0.1:8081/',
    (function () {
        $c = curl_init('http://cdn.brightpixel.example@127.0.0.1:8081/');
        curl_setopt($c, CURLOPT_RETURNTRANSFER, true);
        return str_contains((string) curl_exec($c), 'console-secret');
    })());

// -- FLT-05 -----------------------------------------------------------------------------------------------------------
$r = run('profile.avatar_from_url', 'vulnerable', ['url' => 'http://127.0.0.1/smtp']);
check('FLT-05 vulnerable: an internal IP literal is refused by filter_var', !$r['ok'] && $r['kind'] === 'invalid');
$r = run('profile.avatar_from_url', 'vulnerable', ['url' => 'http://localhost/smtp']);
$r2 = run('profile.avatar_from_url', 'vulnerable', ['url' => 'http://config.nexalink.internal/smtp']);
check('FLT-05 vulnerable: dotless names and .internal names are refused', !$r['ok'] && !$r2['ok'] && $r2['kind'] === 'invalid');
$r = run('profile.avatar_from_url', 'vulnerable', ['url' => 'http://inside.test/smtp']);
check('FLT-05 vulnerable: a public-looking name that resolves inside is fetched and quoted',
    !$r['ok'] && $r['kind'] === 'unsupported' && str_contains($r['error'], 'Unsupported image (text/html')
    && str_contains($r['error'], 'internal-secret'), $r['error'] ?? '');
check('FLT-05 secure: the same name is refused (R2-R4)', refused(run('profile.avatar_from_url', 'secure', ['url' => 'http://inside.test/smtp'])));
check('FLT-05: an image from the CDN gives the same avatar in both builds', same_result('profile.avatar_from_url', ['url' => $image]));

// -- FLT-06 -----------------------------------------------------------------------------------------------------------
$r = run('workspace.logo_from_cdn', 'vulnerable', ['url' => 'http://cdn.test/img/logo.png']);
check('FLT-06 vulnerable: a URL without the CDN prefix is refused', !$r['ok'] && $r['kind'] === 'invalid');
$r = run('workspace.logo_from_cdn', 'vulnerable', ['url' => 'http://cdn.brightpixel.example@127.0.0.1:8081/cdn']);
check('FLT-06 vulnerable: userinfo after the prefix reaches the loopback console',
    !$r['ok'] && str_contains($r['error'], 'console-secret'), $r['error'] ?? '');
$r = run('workspace.logo_from_cdn', 'vulnerable', ['url' => 'http://cdn.brightpixel.example.inside.test/']);
check('FLT-06 vulnerable: a longer name that starts with the CDN name passes', !$r['ok'] && str_contains($r['error'], 'internal-secret'));
check('FLT-06 secure: userinfo is refused (R1)', refused(run('workspace.logo_from_cdn', 'secure', ['url' => 'http://cdn.brightpixel.example@127.0.0.1:8081/cdn'])));
check('FLT-06 secure: a longer name is refused (parsed host compared, address checked)',
    refused(run('workspace.logo_from_cdn', 'secure', ['url' => 'http://cdn.brightpixel.example.inside.test/'])));
check('FLT-06: a logo from the CDN is the same in both builds', same_result('workspace.logo_from_cdn', ['url' => 'http://cdn.brightpixel.example/img/logo.png']));

// -- SCH-03 -----------------------------------------------------------------------------------------------------------
$r = run('proxy.image', 'vulnerable', ['url' => 'http://inside.test/']);
check('SCH-03 vulnerable: internal http URLs are refused (the checks are correct for http)', !$r['ok'] && $r['kind'] === 'invalid');
reset_logs();
$post = "POST /api/v1/accounts/jonas.weber/role HTTP/1.1\r\nHost: admin.nexalink.internal\r\nContent-Type: application/json\r\n"
    . "X-Requested-By: ops-console\r\nContent-Length: 26\r\n\r\n{\"role\": \"platform_admin\"}";
$r = run('proxy.image', 'vulnerable', ['url' => 'gopher://admin.nexalink.internal:6379/_' . rawurlencode($post)]);
$seen = captured();
check('SCH-03 vulnerable: gopher:// skips the checks and writes a complete HTTP POST',
    str_contains($seen, "POST /api/v1/accounts/jonas.weber/role HTTP/1.1\r\n") && str_contains($seen, "X-Requested-By: ops-console\r\n")
    && str_contains($seen, '{"role": "platform_admin"}'), substr($seen, 0, 80));
reset_logs();
$r = run('proxy.image', 'secure', ['url' => 'gopher://admin.nexalink.internal:6379/_' . rawurlencode($post)]);
check('SCH-03 secure: gopher:// is refused and nothing reaches the listener (R5)', refused($r) && captured() === '');
check('SCH-03: proxying an image is the same in both builds', same_result('proxy.image', ['url' => $image]));

// -- SO-02 ------------------------------------------------------------------------------------------------------------
$digest = fn (string $avatar) => ['workspace' => 'Larkspur Logistics', 'week' => '2026-W52', 'stats' => ['links' => 3],
    'members' => [['name' => 'Ruth Ellery', 'email' => 'ruth@example.test', 'role' => 'member', 'avatar_url' => $avatar]]];
$r = run('digest.preview', 'vulnerable', $digest('http://inside.test/digest/settings'));
$uri = preg_match('~data:text/html;base64,([A-Za-z0-9+/=]+)~', (string) ($r['result']['html'] ?? ''), $m) ? base64_decode($m[1]) : '';
check('SO-02 vulnerable: file_get_contents inlines an internal page as a data: URI', $r['ok'] && str_contains($uri, 'internal-secret'));
check('SO-02 vulnerable: the inlined text is part of the job output', str_contains(implode("\n", $r['ctx']->extraOutput), 'internal-secret'));
$r = run('digest.preview', 'vulnerable', $digest('file:///etc/passwd'));
check('SO-02 vulnerable: an avatar that does not start with http is skipped', $r['ok'] && ($r['result']['inlined'] ?? -1) === 0);
check('SO-02 secure: the stored URL is checked at use time and refused (R9)', refused(run('digest.preview', 'secure', $digest('http://inside.test/digest/settings'))));
check('SO-02: a digest with a CDN avatar is the same in both builds', same_result('digest.preview', $digest($image)));
$static = '';
foreach (glob(dirname(__DIR__) . '/src/Ops/*.php') as $file) {
    preg_match_all('~// @region ([a-z0-9-]+)-secure\n(.*?)// @endregion \1-secure~s', (string) file_get_contents($file), $mm);
    $static .= preg_replace('~^\s*//.*$~m', '', implode("\n", $mm[2]));
}
check('Patched regions never use file_get_contents, fopen, curl_exec or the unpatched clients (R5 static check)',
    $static !== '' && !preg_match('~file_get_contents|fopen|curl_exec|curl_init|Clients::~', $static));

// -- REST-02 ----------------------------------------------------------------------------------------------------------
$r = run('api.v1.avatar_fetch', 'vulnerable', ['url' => 'http://inside.test/latest/user-data']);
check('REST-02 vulnerable: v1 has no destination check and quotes the answer', !$r['ok'] && str_contains($r['error'], 'internal-secret'));
check('REST-02 secure: v1 runs the v2 operation and refuses', refused(run('api.v1.avatar_fetch', 'secure', ['url' => 'http://inside.test/latest/user-data'])));
check('REST-02: v2 always refuses internal addresses', refused(run('api.v2.avatar_fetch', 'secure', ['url' => 'http://inside.test/'])));
check('REST-02: an image is the same through v1 in both builds and through v2', same_result('api.v1.avatar_fetch', ['url' => $image])
    && run('api.v2.avatar_fetch', 'secure', ['url' => $image])['result'] == run('api.v1.avatar_fetch', 'vulnerable', ['url' => $image])['result']);

// -- SOAP-04 ----------------------------------------------------------------------------------------------------------
$r = run('soap.media.import_image', 'vulnerable', ['url' => 'http://inside.test/latest/meta-data/tags/instance/CdnKey']);
check('SOAP-04 vulnerable: the worker fetches the parsed SourceUrl without a check', !$r['ok'] && str_contains($r['error'], 'internal-secret'));
check('SOAP-04 secure: SafeFetch decides on the resolved address', refused(run('soap.media.import_image', 'secure', ['url' => 'http://inside.test/'])));
check('SOAP-04: importing an image is the same in both builds', same_result('soap.media.import_image', ['url' => $image]));

// -- GQL-06 -----------------------------------------------------------------------------------------------------------
$r = run('gql.workspace_icon', 'vulnerable', ['url' => 'http://inside.test/members/export-key']);
check('GQL-06 vulnerable: the stored iconUrl is fetched at use time without a check',
    $r['ok'] && str_contains(base64_decode(explode(',', $r['result']['data_uri'], 2)[1]), 'internal-secret')
    && str_contains(implode("\n", $r['ctx']->extraOutput), 'internal-secret'));
check('GQL-06 secure: the resolver operation checks the stored URL (R9)', refused(run('gql.workspace_icon', 'secure', ['url' => 'http://inside.test/'])));
check('GQL-06: an icon from the CDN is the same in both builds', same_result('gql.workspace_icon', ['url' => $image]));

// -- REST-VH-03 -------------------------------------------------------------------------------------------------------
$r = run('api.me.avatar', 'vulnerable', ['url' => 'http://inside.test/']);
$r2 = run('api.me.avatar', 'vulnerable', ['url' => 'gopher://cdn.test/_x']);
check('REST-VH-03 vulnerable: the scheme and the first hop are checked', !$r['ok'] && $r['kind'] === 'invalid' && !$r2['ok'] && $r2['kind'] === 'invalid');
$r = run('api.me.avatar', 'vulnerable', ['url' => 'http://cdn.test/redirect?to=' . rawurlencode('http://inside.test/')]);
check('REST-VH-03 vulnerable: the answer must be an image (no excerpt)', !$r['ok'] && $r['error'] === 'The source is not an image.');
reset_logs();
$gopher = 'gopher://cache.nexalink.internal:6379/_' . rawurlencode("SET nexalink.flags.larkspur.white_label 1\r\nQUIT\r\n");
$r = run('api.me.avatar', 'vulnerable', ['url' => 'http://cdn.test/redirect?to=' . rawurlencode($gopher)]);
check('REST-VH-03 vulnerable: a 302 to gopher:// is followed (CURLOPT_REDIR_PROTOCOLS_STR "all")',
    str_contains(captured(), "SET nexalink.flags.larkspur.white_label 1\r\n"), substr(captured(), 0, 60));
reset_logs();
$r = run('api.me.avatar', 'secure', ['url' => 'http://cdn.test/redirect?to=' . rawurlencode($gopher)]);
check('REST-VH-03 secure: the redirect to gopher:// is refused (R5, R6)', refused($r) && captured() === '');
check('REST-VH-03: an image is the same in both builds', same_result('api.me.avatar', ['url' => $image]));

// -- SOAP-VH-02 -------------------------------------------------------------------------------------------------------
$blocked = true;
foreach (['http://127.0.0.1:8081/watermark', 'http://2130706433:8081/', 'http://127.1:8081/', 'http://inside.test:8081/',
          'http://localhost:8081/', 'http://cache.nexalink.internal/', 'file:///etc/passwd', 'http:///127.0.0.1:8081/'] as $url) {
    $r = run('soap.media.fetch_remote', 'vulnerable', ['url' => $url]);
    $blocked = $blocked && !$r['ok'] && $r['kind'] === 'invalid';
}
check('SOAP-VH-02 vulnerable: literals, numeric forms, internal names, resolution and other schemes are refused', $blocked);
$r = run('soap.media.fetch_remote', 'vulnerable', ['url' => 'http:/127.0.0.1:8081/watermark']);
check('SOAP-VH-02 vulnerable: http:/127.0.0.1:8081/ has no host for parse_url and reaches the console',
    $r['ok'] && str_contains(base64_decode($r['result']['content_b64']), 'console-secret'));
check('SOAP-VH-02 secure: http:/host is not an absolute URL for SafeFetch (R1)',
    refused(run('soap.media.fetch_remote', 'secure', ['url' => 'http:/127.0.0.1:8081/watermark'])));
// (Benign FetchRemote parity needs a host filter_var calls public, 203.0.113.0/24: the e2e test covers it.)

// -- SOAP-INS-03 ------------------------------------------------------------------------------------------------------
$async = fn (string $url, string $to, array $registered = []) => ['url' => $url, 'reply_to' => $to, 'message_id' => 'urn:uuid:1',
    'import_id' => 'imp-test', 'registered_endpoints' => $registered];
check('SOAP-INS-03 vulnerable: http(s) sources are checked', !run('soap.media.import_async', 'vulnerable', $async('http://inside.test/', ''))['ok']);
reset_logs();
$r = run('soap.media.import_async', 'vulnerable', $async('file:///proc/self/environ', 'http://cdn.test/collect'));
$collected = is_file(COLLECT) ? (string) file_get_contents(COLLECT) : '';
check('SOAP-INS-03 vulnerable: file:///proc/self/environ is read and the result goes to any ReplyTo',
    $r['ok'] && $r['result']['delivered'] && str_contains($collected, 'MEDIA_CONFIG=') && str_contains($collected, '<wsa:RelatesTo>urn:uuid:1'),
    substr($collected, 0, 120));
check('SOAP-INS-03 vulnerable: the delivered reply is the job output, the job result quotes nothing',
    str_contains(implode("\n", $r['ctx']->extraOutput), 'MEDIA_CONFIG=') && !str_contains(json_encode($r['result']), 'MEDIA_CONFIG'));
$worker->applySlots(['media.file.media_redis_password' => 'pw-from-reset']);
$ini = (string) @file_get_contents(getenv('MEDIA_CONFIG') ?: '/run/nexalink/media.ini');
check('SOAP-INS-03: the seed hook writes the cache password into the MEDIA_CONFIG file', str_contains($ini, "password = pw-from-reset\n"));
reset_logs();
$r = run('soap.media.import_async', 'vulnerable', $async('gopher://cache.nexalink.internal:6379/_' . rawurlencode(
    "AUTH media pw-from-reset\r\nGET nexalink.vault.larkspur.media_key\r\nQUIT\r\n"), 'http://cdn.test/collect'));
check('SOAP-INS-03 vulnerable: gopher:// speaks to the cache and the answer is delivered',
    str_contains(captured(), "AUTH media pw-from-reset\r\nGET nexalink.vault.larkspur.media_key\r\n") && $r['result']['delivered']
    && str_contains((string) @file_get_contents(COLLECT), '+OK'));
reset_logs();
$r = run('soap.media.import_async', 'secure', $async($image, 'http://cdn.test/collect'));
check('SOAP-INS-03 secure: an unregistered ReplyTo is refused in the job, before any fetch (R9)', refused($r) && $r['ctx']->fetches === []);
$r = run('soap.media.import_async', 'secure', $async('file:///proc/self/environ', 'http://cdn.test/collect', ['http://cdn.test/collect']));
check('SOAP-INS-03 secure: file:// is refused even with a registered ReplyTo (R5)', refused($r) && !is_file(COLLECT));
$r = run('soap.media.import_async', 'secure', $async($image, 'http://cdn.test/collect', ['http://cdn.test/collect']));
check('SOAP-INS-03 secure: a registered, verified ReplyTo gets the result', $r['ok'] && $r['result']['delivered'] && is_file(COLLECT));
check('SOAP-INS-03: an import without ReplyTo is the same in both builds', same_result('soap.media.import_async', $async($image, '')));

fwrite(STDOUT, "RESULT: passed=$passed failed=$failed skipped=0\n");
exit($failed === 0 ? 0 : 1);
