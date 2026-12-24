<?php
// SafeFetch.php and Clients.php, in the media image as uid 33 with no network at all, a resolver of its own on
// 127.0.0.1:53 (a forked UDP responder) and unprivileged low ports (./nexalink test, suite "Shared request library:
// PHP"):
//
//   docker run --rm --network none --dns 127.0.0.1 --sysctl net.ipv4.ip_unprivileged_port_start=0 -u 33:33 ... \
//     php /opt/nexalink/lib/tests/safe_fetch_test.php
//
// Prints one line per test and "RESULT: passed=N failed=M skipped=0". The real policy refuses loopback, so the fetch
// tests use a policy that allows 127.0.0.0/8 except 127.0.0.1 ("internal"), with php -S listeners on 127.0.0.1,
// 127.0.0.2 and 127.0.0.3. The real policy is tested on its own.
declare(strict_types=1);

require __DIR__ . '/../Http.php';
require __DIR__ . '/../Worker.php';
require __DIR__ . '/../SafeFetch.php';
require __DIR__ . '/../Clients.php';

use NexaLink\Clients;
use NexaLink\Context;
use NexaLink\FetchRefused;
use NexaLink\SafeFetch;
use NexaLink\Worker;

const SEEN_LOG = '/tmp/sf_seen.log';
const DNS_COUNTS = '/tmp/sf_dns_counts.json';
const ROUTER = '/tmp/sf_router.php';

$policyFile = null;
foreach ([getenv('NEXALINK_POLICY') ?: '', '/opt/nexalink/policy.json', dirname(__DIR__, 2) . '/policy.json'] as $candidate) {
    if ($candidate !== '' && is_file($candidate)) {
        $policyFile = $candidate;
        break;
    }
}
$policyData = json_decode((string) file_get_contents((string) $policyFile), true);
function test_policy(array $over = []): array
{
    global $policyData;
    return SafeFetch::policyFrom(array_merge($policyData, ['allow_networks' => ['127.0.0.0/8'], 'deny_addresses' => ['127.0.0.1'],
        'connect_timeout_s' => 2, 'total_timeout_s' => 4, 'max_bytes' => 4096], $over));
}
$POL = test_policy();
$REAL = SafeFetch::loadPolicy($policyFile, '203.0.113');

// -- an authoritative resolver on 127.0.0.1:53, forked ------------------------------------------------------------------
const ZONE = [
    'ok.test' => ['A' => ['127.0.0.2']],
    'ok3.test' => ['A' => ['127.0.0.3']],
    'internal.test' => ['A' => ['127.0.0.1']],
    'mixed.test' => ['A' => ['127.0.0.2', '127.0.0.1']],
    'dual.test' => ['A' => ['127.0.0.2'], 'AAAA' => ['::1']],
    'mapped.test' => ['AAAA' => ['::ffff:127.0.0.1']],
    'mapped-ok.test' => ['AAAA' => ['::ffff:127.0.0.2']],
    'v6.test' => ['AAAA' => ['::1']],
    'nat64.test' => ['AAAA' => ['64:ff9b::7f00:2']],
    'metadata.test' => ['A' => ['169.254.169.254']],
];

function dns_answer(string $msg, array &$counts): string
{
    $off = 12;
    $labels = [];
    while (ord($msg[$off]) !== 0) {
        $len = ord($msg[$off]);
        $labels[] = substr($msg, $off + 1, $len);
        $off += $len + 1;
    }
    $off += 1;
    $qtype = unpack('n', substr($msg, $off, 2))[1];
    $question = substr($msg, 12, $off + 4 - 12);
    $name = strtolower(implode('.', $labels));
    $type = [1 => 'A', 28 => 'AAAA'][$qtype] ?? (string) $qtype;
    $key = "$name/$type";
    $counts[$key] = ($counts[$key] ?? 0) + 1;
    $rcode = 0;
    $values = [];
    if (str_ends_with($name, '.rebind.test')) {
        if ($type === 'A') {
            $values = [$counts[$key] === 1 ? '127.0.0.2' : '127.0.0.1'];
        }
    } elseif (isset(ZONE[$name])) {
        $values = ZONE[$name][$type] ?? [];
    } else {
        $rcode = 3;
    }
    $answers = '';
    foreach ($values as $v) {
        $rdata = inet_pton($v);
        $answers .= pack('nnnNn', 0xc00c, $qtype, 1, 0, strlen($rdata)) . $rdata;
    }
    $flags = 0x8000 | 0x0400 | (unpack('n', substr($msg, 2, 2))[1] & 0x0100) | 0x0080 | $rcode;
    return substr($msg, 0, 2) . pack('nnnnn', $flags, 1, count($values), 0, 0) . $question . $answers;
}

$dnsSocket = stream_socket_server('udp://127.0.0.1:53', $errno, $errstr, STREAM_SERVER_BIND);
if ($dnsSocket === false) {
    fwrite(STDERR, "cannot bind 127.0.0.1:53: $errstr\n");
    echo "RESULT: passed=0 failed=1 skipped=0\n";
    exit(1);
}
file_put_contents(DNS_COUNTS, '{}');
$dnsPid = pcntl_fork();
if ($dnsPid === 0) {
    $counts = [];
    while (true) {
        $msg = stream_socket_recvfrom($dnsSocket, 1500, 0, $peer);
        if ($msg === false || strlen($msg) < 17) {
            continue;
        }
        $reply = dns_answer($msg, $counts);
        file_put_contents(DNS_COUNTS, json_encode($counts), LOCK_EX);
        stream_socket_sendto($dnsSocket, $reply, 0, $peer);
    }
}
fclose($dnsSocket);

function dns_count(string $key): int
{
    return (int) (json_decode((string) file_get_contents(DNS_COUNTS), true)[$key] ?? 0);
}

// -- php -S listeners -------------------------------------------------------------------------------------------------
file_put_contents(ROUTER, <<<'PHP'
<?php
$uri = $_SERVER['REQUEST_URI'];
$method = $_SERVER['REQUEST_METHOD'];
$body = file_get_contents('php://input');
$headers = array_change_key_case(getallheaders(), CASE_LOWER);
$listen = getenv('LISTEN');
file_put_contents('/tmp/sf_seen.log', json_encode(['method' => $method, 'path' => $uri, 'headers' => $headers,
    'body' => $body, 'server' => explode(':', $listen)[0], 'port' => (int) explode(':', $listen)[1]]) . "\n",
    FILE_APPEND | LOCK_EX);
$p = explode('/', $uri);
header('Content-Type: text/plain');
if (str_starts_with($uri, '/redirect/')) {
    header('Location: ' . rawurldecode(implode('/', array_slice($p, 3))), true, (int) $p[2]);
    return true;
}
if (str_starts_with($uri, '/hop/')) {
    $n = (int) $p[2];
    if ($n > 0) {
        header("Location: /hop/" . ($n - 1), true, 302);
        return true;
    }
    echo 'end of the chain';
    return true;
}
if (str_starts_with($uri, '/big/')) {
    header('Content-Length: ' . (int) $p[2]);
    echo str_repeat('a', (int) $p[2]);
    return true;
}
if (str_starts_with($uri, '/stream/')) {
    for ($i = 0, $n = (int) $p[2]; $i < $n; $i += 1000) {
        echo str_repeat('b', min(1000, $n - $i));
        flush();
    }
    return true;
}
if (str_starts_with($uri, '/ctype/')) {
    header('Content-Type: ' . rawurldecode($p[2]));
    echo 'typed';
    return true;
}
if (str_starts_with($uri, '/status/')) {
    http_response_code((int) $p[2]);
    echo 'status page';
    return true;
}
if (str_starts_with($uri, '/slow/')) {
    sleep((int) $p[2]);
    echo 'late';
    return true;
}
echo "$method $uri via $listen" . ($body !== '' ? " body=$body" : '');
return true;
PHP);
$procs = [];
foreach (['127.0.0.1:80', '127.0.0.2:80', '127.0.0.3:80', '127.0.0.2:8080'] as $listen) {
    $procs[] = proc_open(['php', '-S', $listen, ROUTER], [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']],
        $pipes, null, ['LISTEN' => $listen, 'PHP_CLI_SERVER_WORKERS' => '4', 'PATH' => getenv('PATH')]);
}
foreach (['127.0.0.1:80', '127.0.0.2:80', '127.0.0.3:80', '127.0.0.2:8080'] as $listen) {
    [$a, $p] = explode(':', $listen);
    for ($i = 0; $i < 50 && !@fsockopen($a, (int) $p, $e, $s, 0.1); $i++) {
        usleep(100000);
    }
}

function seen(): array
{
    if (!is_file(SEEN_LOG)) {
        return [];
    }
    return array_map(static fn($l) => json_decode($l, true), array_filter(explode("\n", (string) file_get_contents(SEEN_LOG))));
}
function hits(string $server): array
{
    return array_values(array_filter(seen(), static fn($s) => $s['server'] === $server));
}
function clear_seen(): void
{
    file_put_contents(SEEN_LOG, '');
}

// -- harness -------------------------------------------------------------------------------------------------------
$passed = 0;
$failed = 0;
function check(string $name, callable $fn): void
{
    global $passed, $failed;
    clear_seen();
    try {
        $fn();
        $passed++;
        echo "ok - $name\n";
    } catch (Throwable $e) {
        $failed++;
        echo "FAIL - $name: " . $e->getMessage() . ' (line ' . $e->getLine() . ")\n";
    }
}
function expect(bool $cond, string $msg = 'expectation failed'): void
{
    if (!$cond) {
        throw new RuntimeException($msg);
    }
}
function refused(string $url, string $reason, ?array $pol = null, string $method = 'GET', array $headers = [],
                 ?string $body = null, string $purpose = 'generic'): FetchRefused
{
    global $POL;
    try {
        SafeFetch::fetch($url, $method, $headers, $body, $purpose, $pol ?? $POL);
    } catch (FetchRefused $e) {
        expect($e->reason === $reason, "$url: reason {$e->reason} ({$e->detail}), expected $reason");
        expect($e->getMessage() === SafeFetch::USER_MESSAGE && (string) $e === SafeFetch::USER_MESSAGE, 'message');
        return $e;
    }
    throw new RuntimeException("$url was not refused");
}
function redirect_url(int $code, string $target, string $host = 'ok.test'): string
{
    return "http://$host/redirect/$code/" . rawurlencode($target);
}
function ctx(): Context
{
    static $worker = null;
    $worker ??= new Worker('test', 'php', []);
    return new Context($worker, 'job', 'op', null, 'secure', [], [], 'test');
}

// == the real policy ====================================================================================================
check('the real policy allows the simulated internet', function () use ($REAL) {
    foreach (['203.0.113.10', '203.0.113.1', '203.0.113.254', '::ffff:203.0.113.10', '::ffff:cb00:710a'] as $a) {
        expect(SafeFetch::allowsAddress($REAL, $a), $a);
    }
});

check('the real policy refuses everything else, after unwrapping', function () use ($REAL) {
    foreach (['203.0.113.40', '203.0.113.101', '203.0.113.104', '203.0.113.107', '127.0.0.1', '127.0.0.2', '0.0.0.0',
        '10.0.0.1', '172.16.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1', '192.0.2.1', '198.51.100.10', '224.0.0.1',
        '240.0.0.1', '255.255.255.255', '8.8.8.8', '::', '::1', 'fe80::1', 'fd00::1', 'ff02::1', '2001:db8::1',
        '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:169.254.169.254', '::127.0.0.1', '::a9fe:a9fe', '64:ff9b::7f00:1',
        '64:ff9b::a9fe:a9fe', '2002:7f00:1::', '2002:a9fe:a9fe::', '2001:0:4136:e378:8000:63bf:80ff:fffe',
        '64:ff9b::cb00:710a', '2002:cb00:710a::', '::cb00:710a', 'fe80::1%eth0', 'not-an-address', ''] as $a) {
        expect(!SafeFetch::allowsAddress($REAL, $a), $a);
    }
});

check('the real policy values, content types and INET_NET', function () use ($REAL, $policyFile) {
    expect($REAL['schemes'] === ['http', 'https'] && $REAL['ports'] === [80, 443, 8080]);
    expect($REAL['max_redirects'] === 3 && $REAL['connect_timeout_s'] === 5.0 && $REAL['total_timeout_s'] === 10.0);
    expect($REAL['max_bytes'] === 2097152);
    expect(SafeFetch::allowsContentType($REAL, 'image', 'image/png') && !SafeFetch::allowsContentType($REAL, 'image', 'text/html'));
    expect(SafeFetch::allowsContentType($REAL, 'generic', 'x/y'));
    $other = SafeFetch::loadPolicy($policyFile, '198.51.100');
    expect(SafeFetch::allowsAddress($other, '198.51.100.10') && !SafeFetch::allowsAddress($other, '198.51.100.40'));
    expect(!SafeFetch::allowsAddress($other, '203.0.113.10'));
    expect(SafeFetch::loadPolicy()['allow_networks'] === $REAL['allow_networks']);
});

check('the real policy refuses internal destinations before connecting', function () use ($REAL) {
    foreach (['http://127.0.0.1/', 'http://127.0.0.2/', 'http://169.254.169.254/latest/meta-data/',
        'http://[::ffff:169.254.169.254]/', 'http://[fd00:ec2::254]/', 'http://metadata.test/', 'http://ok.test/'] as $url) {
        refused($url, 'address', $REAL);
    }
    expect(seen() === [], 'a listener was contacted');
    $check = SafeFetch::checkUrl('http://203.0.113.10:8080/feed.xml', $REAL);
    expect($check['ip'] === '203.0.113.10' && $check['parts']['port'] === 8080);
    try {
        SafeFetch::checkUrl('http://203.0.113.10:6379/', $REAL);
        throw new RuntimeException('port 6379 allowed');
    } catch (FetchRefused $e) {
        expect($e->reason === 'port');
    }
});

check('unwrap every embedding', function () {
    foreach ([['::ffff:127.0.0.1', '127.0.0.1'], ['::127.0.0.1', '127.0.0.1'], ['64:ff9b::7f00:1', '127.0.0.1'],
        ['2002:7f00:1::', '127.0.0.1'], ['2002:a9fe:a9fe:1234::1', '169.254.169.254'],
        ['2001:0:4136:e378:8000:63bf:80ff:fffe', '127.0.0.1'], ['10.1.2.3', '10.1.2.3'], ['::1', '::1'], ['::', '::']] as [$a, $inner]) {
        expect(SafeFetch::unwrap($a)['address'] === $inner, $a);
    }
    expect(SafeFetch::unwrap('example.com') === null && SafeFetch::unwrap('127.1') === null);
});

// == R1 ==================================================================================================================
check('R1 refuses ambiguous and foreign URLs before any lookup or connection', function () {
    $cases = [
        ['http://user:pass@ok.test/', 'userinfo'], ['http://ok.test@127.0.0.1/', 'userinfo'], ['http://@ok.test/', 'userinfo'],
        ['http://ok.test%40127.0.0.1/', 'host'], ['http://ok.test\\@127.0.0.1/', 'parse'], ['http:\\\\ok.test\\', 'parse'],
        ["http://ok.test/\r\nX-Injected: 1", 'parse'], ['http://ok.test/a b', 'parse'], ["http://ok.test/\t", 'parse'],
        [' http://ok.test/', 'parse'], ["http://ok.test/\x00", 'parse'], ['http://ök.test/', 'parse'], ['http://127。0。0。1/', 'parse'],
        ['http:///path', 'host'], ['http://:80/', 'host'], ['http://', 'host'],
        ['http://%31%32%37.0.0.1/', 'host'], ['http://%6f%6b.test/', 'host'],
        ['http://2130706433/', 'host'], ['http://0177.0.0.1/', 'host'], ['http://0x7f.0.0.1/', 'host'], ['http://0x7f000001/', 'host'],
        ['http://127.1/', 'host'], ['http://017700000001/', 'host'], ['http://0/', 'host'], ['http://127.0.0.01/', 'host'],
        ['http://127.0.0.256/', 'host'], ['http://1.2.3.4.5/', 'host'], ['http://2852039166/', 'host'],
        ['http://ok.test./', 'host'], ['http://127.0.0.2./', 'host'], ['http://ok..test/', 'host'], ['http://ok_test/', 'host'],
        ['http://[::1/', 'parse'], ['http://[::1%25eth0]/', 'host'], ['http://[not-v6]/', 'host'], ['http://[127.0.0.2]/', 'host'],
        ['http://ok.test:81/', 'port'], ['http://ok.test:22/', 'port'], ['http://ok.test:0/', 'port'], ['http://ok.test:99999/', 'port'],
        ['http://ok.test:+80/', 'port'], ['http://ok.test:80a/', 'port'], ['http://ok.test:/', 'port'], ['http://ok.test:0080/', 'port'],
        ['file:///etc/passwd', 'scheme'], ['file:/etc/passwd', 'scheme'], ['FILE:///etc/passwd', 'scheme'],
        ['gopher://ok.test:80/_x', 'scheme'], ['GOPHER://ok.test/_x', 'scheme'], ['dict://ok.test:80/info', 'scheme'],
        ['ftp://ok.test/', 'scheme'], ['ldap://ok.test/', 'scheme'], ['data:text/plain,hi', 'scheme'],
        ['php://filter/resource=/etc/passwd', 'scheme'], ['phar:///tmp/x.phar/a', 'scheme'], ['expect://id', 'scheme'],
        ['compress.zlib:///etc/passwd', 'scheme'], ['glob:///etc/*', 'scheme'], ['javascript:alert(1)', 'scheme'],
        ['http:/127.0.0.1/single-slash', 'parse'], ['//ok.test/', 'parse'], ['ok.test', 'parse'], ['', 'parse'],
        ['http://ok.test/' . str_repeat('a', 2100), 'parse'],
    ];
    foreach ($cases as [$url, $reason]) {
        refused($url, $reason);
    }
    expect(seen() === [], 'a listener was contacted');
});

check('R1 the request is built from the parsed parts', function () use ($POL) {
    $r = SafeFetch::fetch('HTTP://OK.TEST/a/b?x=1&y=%2F#fragment', policy: $POL);
    $s = hits('127.0.0.2')[0];
    expect($s['path'] === '/a/b?x=1&y=%2F', $s['path']);
    expect($s['headers']['host'] === 'ok.test', $s['headers']['host']);
    expect($r['url'] === 'http://ok.test/a/b?x=1&y=%2F' && $r['connected'] === '127.0.0.2');
    clear_seen();
    $p = SafeFetch::fetch('http://ok.test:8080/p', policy: $POL);
    expect(str_starts_with($p['body'], 'GET /p via 127.0.0.2:8080'), $p['body']);
    expect(seen()[0]['headers']['host'] === 'ok.test:8080');
    expect(str_contains(SafeFetch::fetch('http://127.0.0.2/literal', policy: $POL)['body'], 'via 127.0.0.2:80'));
    $mapped = SafeFetch::fetch('http://[::ffff:127.0.0.2]/mapped', policy: $POL);
    expect(str_contains($mapped['body'], 'via 127.0.0.2') && $mapped['connected'] === '127.0.0.2', $mapped['body']);
});

check('R1 methods and headers with CR/LF are refused', function () {
    refused('http://ok.test/', 'parse', null, "GET /x HTTP/1.1\r\n");
    refused('http://ok.test/', 'parse', null, 'GET', ['X-A' => "1\r\nX-B: 2"]);
    expect(seen() === []);
});

// == R2, R3, R4 ==========================================================================================================
check('R2/R3 internal destinations are refused, and nothing is contacted', function () {
    foreach (['http://127.0.0.1/', 'http://0.0.0.0/', 'http://[::]/', 'http://[::1]/', 'http://[::ffff:127.0.0.1]/',
        'http://[::ffff:7f00:1]/', 'http://[::127.0.0.1]/', 'http://[0:0:0:0:0:ffff:127.0.0.1]/', 'http://[64:ff9b::7f00:1]/',
        'http://[2002:7f00:1::]/', 'http://[2001:0:4136:e378:8000:63bf:80ff:fffe]/', 'http://[64:ff9b::7f00:2]/',
        'http://[::7f00:2]/', 'http://[2002:7f00:2::]/', 'http://internal.test/', 'http://mixed.test/', 'http://dual.test/',
        'http://mapped.test/', 'http://v6.test/', 'http://nat64.test/', 'http://metadata.test/', 'http://169.254.169.254/'] as $url) {
        refused($url, 'address');
    }
    expect(seen() === [], 'a listener was contacted');
    refused('http://nowhere.test/', 'resolve');
    refused('http://localhost/', 'resolve');          // /etc/hosts is not consulted: only the DNS answer is classified
});

check('R2 an AAAA-only mapped name is classified and pinned as IPv4', function () use ($POL) {
    $r = SafeFetch::fetch('http://mapped-ok.test/aaaa', policy: $POL);
    expect($r['connected'] === '127.0.0.2' && hits('127.0.0.2')[0]['headers']['host'] === 'mapped-ok.test');
});

check('R4 DNS rebinding cannot change the connected address', function () use ($POL) {
    $name = 'first.rebind.test';
    $r = SafeFetch::fetch("http://$name/pinned", policy: $POL);
    expect($r['status'] === 200 && $r['connected'] === '127.0.0.2', json_encode($r));
    expect(dns_count("$name/A") === 1, 'A queries: ' . dns_count("$name/A"));
    expect(array_column(seen(), 'server') === ['127.0.0.2'] && seen()[0]['headers']['host'] === $name);
    $again = array_column(dns_get_record($name, DNS_A) ?: [], 'ip');
    expect($again === ['127.0.0.1'], 'second answer ' . json_encode($again));
    refused("http://$name/second-time", 'address');
    expect(hits('127.0.0.1') === []);
    $hop = 'hop.rebind.test';
    $via = SafeFetch::fetch(redirect_url(302, "http://$hop/after"), policy: $POL);
    expect($via['connected'] === '127.0.0.2' && dns_count("$hop/A") === 1 && hits('127.0.0.1') === []);
});

check('checkUrl validates without fetching', function () use ($POL) {
    $c = SafeFetch::checkUrl('http://ok.test:8080/save?x=1', $POL);
    $p = $c['parts'];
    expect([$p['scheme'], $p['host'], $p['port'], $p['path'], $p['query'], $c['ip']] === ['http', 'ok.test', 8080, '/save', 'x=1', '127.0.0.2']);
    expect(seen() === []);
    foreach ([['http://internal.test/', 'address'], ['file:///etc/passwd', 'scheme'], ['http://2130706433/', 'host']] as [$u, $reason]) {
        try {
            SafeFetch::checkUrl($u, $POL);
            throw new RuntimeException("$u accepted");
        } catch (FetchRefused $e) {
            expect($e->reason === $reason, $u);
        }
    }
});

// == R6 ==================================================================================================================
check('R6 every redirect hop is checked', function () {
    $targets = [['http://127.0.0.1/', 'address'], ['http://internal.test/', 'address'], ['http://[::1]/', 'address'],
        ['http://[::ffff:127.0.0.1]/', 'address'], ['http://169.254.169.254/latest/meta-data/', 'address'],
        ['http://mapped.test/', 'address'], ['http://2130706433/', 'host'], ['http://0x7f.1/', 'host'],
        ['//2130706433/', 'host'], ['//internal.test/x', 'address'], ['file:///etc/passwd', 'scheme'],
        ['gopher://ok.test:80/_x', 'scheme'], ['dict://ok.test:80/x', 'scheme'], ['ftp://ok.test/', 'scheme'],
        ['http://ok.test:22/', 'port'], ['http://user@ok.test/', 'userinfo'], ['http://ok.test\\@127.0.0.1/', 'parse'],
        ['\\\\127.0.0.1\\x', 'parse']];
    foreach ([301, 302, 303, 307, 308] as $code) {
        foreach ($targets as [$target, $reason]) {
            clear_seen();
            refused(redirect_url($code, $target), $reason);
            expect(array_column(seen(), 'server') === ['127.0.0.2'], "$code $target");
        }
    }
});

check('R6 relative, cross-host and counted redirects', function () use ($POL) {
    $r = SafeFetch::fetch(redirect_url(302, '/final'), policy: $POL);
    expect($r['status'] === 200 && $r['redirects'] === ['http://ok.test/final'], json_encode($r['redirects']));
    clear_seen();
    $r = SafeFetch::fetch(redirect_url(302, '../../landing/./x/../there?q=1'), policy: $POL);
    expect($r['redirects'] === ['http://ok.test/landing/there?q=1'] && seen()[1]['path'] === '/landing/there?q=1',
        json_encode($r['redirects']));
    $r = SafeFetch::fetch(redirect_url(301, 'http://ok3.test/other'), policy: $POL);
    expect($r['connected'] === '127.0.0.3');
    $r = SafeFetch::fetch('http://ok.test/hop/3', policy: $POL);
    expect($r['status'] === 200 && count($r['redirects']) === 3);
    clear_seen();
    refused('http://ok.test/hop/4', 'redirect');
    expect(count(seen()) === 4, (string) count(seen()));
    refused('http://ok.test/hop/1', 'redirect', test_policy(['max_redirects' => 0]));
    $manual = SafeFetch::fetch(redirect_url(302, 'http://127.0.0.1/'), policy: $POL, followRedirects: false);
    expect($manual['status'] === 302 && $manual['headers']['location'] === 'http://127.0.0.1/' && hits('127.0.0.1') === []);
});

check('R6 method changes like a browser', function () use ($POL) {
    foreach ([[303, 'POST', 'GET', false], [303, 'PUT', 'GET', false], [302, 'POST', 'GET', false], [301, 'POST', 'GET', false],
        [307, 'POST', 'POST', true], [308, 'POST', 'POST', true], [302, 'PUT', 'PUT', true]] as [$code, $method, $expectMethod, $keeps]) {
        clear_seen();
        SafeFetch::fetch(redirect_url($code, '/landed'), $method, ['Content-Type' => 'application/x-www-form-urlencoded'],
            'secret=1', 'generic', $POL);
        $all = seen();
        $last = end($all);
        expect($last['path'] === '/landed' && $last['method'] === $expectMethod, "$code $method → {$last['method']}");
        expect(($last['body'] === 'secret=1') === $keeps, "$code $method body");
        expect(isset($last['headers']['content-type']) === $keeps, "$code $method content-type");
    }
});

check('R6 credentials and custom headers are dropped when the origin changes', function () use ($POL) {
    $creds = ['Authorization' => 'Bearer abc', 'Cookie' => 'session=xyz', 'X-Api-Key' => 'k-123',
        'Proxy-Authorization' => 'Basic eA==', 'Accept' => 'application/json', 'User-Agent' => 'NexaLink-test'];
    SafeFetch::fetch(redirect_url(302, 'http://ok3.test/elsewhere'), 'GET', $creds, null, 'generic', $POL);
    [$first, $second] = seen();
    expect($first['headers']['authorization'] === 'Bearer abc' && $first['headers']['x-api-key'] === 'k-123');
    expect(!isset($first['headers']['proxy-authorization']));
    foreach (['authorization', 'cookie', 'x-api-key', 'proxy-authorization'] as $h) {
        expect(!isset($second['headers'][$h]), $h);
    }
    expect($second['headers']['accept'] === 'application/json' && $second['headers']['user-agent'] === 'NexaLink-test');
    expect($second['headers']['host'] === 'ok3.test');
    foreach (['http://ok.test:8080/port', 'http://127.0.0.2/same-ip'] as $target) {
        clear_seen();
        SafeFetch::fetch(redirect_url(307, $target), 'GET', $creds, null, 'generic', $POL);
        $s = seen()[1];
        expect(!isset($s['headers']['authorization']) && !isset($s['headers']['cookie']), $target);
    }
    clear_seen();
    SafeFetch::fetch(redirect_url(302, '/same'), 'GET', $creds, null, 'generic', $POL);
    expect(seen()[1]['headers']['authorization'] === 'Bearer abc' && seen()[1]['headers']['cookie'] === 'session=xyz');
});

// == R7, R8 ==============================================================================================================
check('R7 the body is capped', function () use ($POL) {
    expect(strlen(SafeFetch::fetch('http://ok.test/big/4096', policy: $POL)['body']) === 4096);
    refused('http://ok.test/big/4097', 'limit');
    refused('http://ok.test/stream/9000', 'limit');
    expect(strlen(SafeFetch::fetch('http://ok.test/stream/100', policy: $POL)['body']) === 100);
});

check('R7 content types per purpose', function () use ($POL) {
    foreach ([['image', 'image/png', true], ['image', 'text/html', false], ['feed', 'application/rss+xml; charset=utf-8', true],
        ['feed', 'text/html', false], ['json', 'application/json', true], ['json', 'text/plain', false], ['csv', 'text/csv', true],
        ['calendar', 'text/calendar', true], ['html', 'application/json', false], ['generic', 'application/x-anything', true],
        ['document', 'font/woff2', true]] as [$purpose, $ctype, $ok]) {
        $url = 'http://ok.test/ctype/' . rawurlencode($ctype);
        if ($ok) {
            expect(SafeFetch::fetch($url, purpose: $purpose, policy: $POL)['body'] === 'typed', "$purpose $ctype");
        } else {
            refused($url, 'type', null, 'GET', [], null, $purpose);
        }
    }
});

check('R7 timeouts and connection failures', function () {
    $started = microtime(true);
    refused('http://ok3.test/slow/3', 'limit', test_policy(['total_timeout_s' => 1, 'connect_timeout_s' => 1]));
    expect(microtime(true) - $started < 2.5, 'took ' . (microtime(true) - $started));
    refused('http://127.0.0.4/', 'network');
    refused('https://ok.test/', 'network');
});

check('statuses are returned as they are', function () use ($POL) {
    $r = SafeFetch::fetch('http://ok.test/status/404', policy: $POL);
    expect($r['status'] === 404 && $r['body'] === 'status page');
});

check('R8 unknown reasons become network and the message never changes', function () {
    $e = new FetchRefused('something-else', 'detail');
    expect($e->reason === 'network' && $e->getMessage() === SafeFetch::USER_MESSAGE && (string) $e === SafeFetch::USER_MESSAGE);
    expect(FetchRefused::REASONS === ['scheme', 'parse', 'userinfo', 'host', 'resolve', 'address', 'port', 'redirect', 'limit',
        'type', 'network', 'status']);
});

check('fetches and refusals are recorded into the job context', function () use ($POL) {
    $ctx = ctx();
    SafeFetch::fetch('http://ok.test/recorded', policy: $POL, ctx: $ctx);
    try {
        SafeFetch::fetch('http://internal.test/', policy: $POL, ctx: $ctx);
    } catch (FetchRefused) {
    }
    expect($ctx->fetches[0]['client'] === 'safe_fetch' && $ctx->fetches[0]['connected'] === '127.0.0.2');
    expect($ctx->fetches[1]['refused'] === 'address' && $ctx->fetches[1]['connected'] === null);
});

// == the vulnerable-code clients ===========================================================================================
check('Clients::curl passes options through and records the connection', function () {
    $ctx = ctx();
    $r = Clients::curl('http://2130706433/curl', [], $ctx);
    expect($r['status'] === 200 && str_starts_with($r['body'], 'GET /curl via 127.0.0.1:80'), $r['body']);
    expect($r['primary_ip'] === '127.0.0.1' && $r['primary_port'] === 80 && $r['errno'] === 0);
    expect($ctx->fetches[0]['client'] === 'curl' && $ctx->fetches[0]['connected'] === '127.0.0.1' && $ctx->fetches[0]['status'] === 200);
    $first = Clients::curl(redirect_url(302, 'http://127.0.0.1/inside'), [], $ctx);
    expect($first['status'] === 302 && $first['headers']['location'] === 'http://127.0.0.1/inside');
    $followed = Clients::curl(redirect_url(302, 'http://127.0.0.1/inside'), [CURLOPT_FOLLOWLOCATION => true], $ctx);
    expect($followed['status'] === 200 && $followed['effective_url'] === 'http://127.0.0.1/inside' && $followed['primary_ip'] === '127.0.0.1');
    $blocked = Clients::curl(redirect_url(302, 'gopher://127.0.0.1:80/_x'),
        [CURLOPT_FOLLOWLOCATION => true, CURLOPT_REDIR_PROTOCOLS_STR => 'http,https'], $ctx);
    expect($blocked['errno'] === CURLE_UNSUPPORTED_PROTOCOL, (string) $blocked['errno']);
    $local = Clients::curl('file:///etc/hostname', [], $ctx);
    expect($local['errno'] === 0 && $local['body'] !== '', 'libcurl default reads files');
    $refusedFile = Clients::curl('file:///etc/hostname', [CURLOPT_PROTOCOLS_STR => 'http,https'], $ctx);
    expect($refusedFile['errno'] === CURLE_UNSUPPORTED_PROTOCOL && $refusedFile['body'] === '');
    $posted = Clients::curl('http://127.0.0.2/post', [CURLOPT_POSTFIELDS => 'k=v', CURLOPT_RETURNTRANSFER => true], $ctx);
    expect(str_ends_with($posted['body'], 'body=k=v'), $posted['body']);
    $down = Clients::curl('http://127.0.0.4/', [], $ctx);
    expect($down['errno'] === CURLE_COULDNT_CONNECT && $down['status'] === 0);
    expect(end($ctx->fetches)['error_code'] === CURLE_COULDNT_CONNECT);
});

check('Clients::fileGetContents uses PHP stream wrappers and records the outcome', function () {
    $ctx = ctx();
    $r = Clients::fileGetContents('http://0x7f000001/fgc', $ctx);
    expect($r['ok'] && $r['status'] === 200 && str_starts_with($r['body'], 'GET /fgc via 127.0.0.1:80'), $r['body']);
    expect($r['connected'] === '127.0.0.1' && $ctx->fetches[0]['client'] === 'file_get_contents' && $ctx->fetches[0]['connected'] === '127.0.0.1');
    $local = Clients::fileGetContents('file:///etc/hostname', $ctx);
    expect($local['ok'] && $local['body'] !== '' && $local['connected'] === null);
    $missing = Clients::fileGetContents('http://127.0.0.2/status/404', $ctx);
    expect($missing['status'] === 404 && $missing['body'] === 'status page');
    $followed = Clients::fileGetContents(redirect_url(302, 'http://127.0.0.1/after'), $ctx);
    expect($followed['status'] === 200 && str_contains($followed['body'], 'GET /after via 127.0.0.1'), $followed['body']);
    $down = Clients::fileGetContents('http://127.0.0.4/', $ctx);
    expect(!$down['ok'] && $down['error'] !== '');
    expect(end($ctx->fetches)['error'] !== null);
});

foreach ($procs as $p) {
    proc_terminate($p);
}
posix_kill($dnsPid, SIGTERM);
pcntl_waitpid($dnsPid, $status);
echo "RESULT: passed=$passed failed=$failed skipped=0\n";
exit($failed === 0 ? 0 : 1);
