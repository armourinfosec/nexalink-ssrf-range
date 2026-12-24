<?php
// The PHP engines NexaLink's vulnerable media code uses, each recording what it reached into the job's Context, for
// the validator's evidence line. Neither applies the destination policy: secure code uses SafeFetch::fetch.
//
// Clients::curl($url, $opts, $ctx)          ext-curl with the caller's CURLOPT_* options passed through (libcurl's
//                                           defaults otherwise: every protocol it was built with, no redirects);
//                                           records CURLINFO_PRIMARY_IP/PORT, the effective URL, status and errno.
// Clients::fileGetContents($url, $ctx)      PHP's stream wrappers exactly as file_get_contents uses them (http, https,
//                                           ftp, file, data, php, …, redirects followed as PHP does), opened with
//                                           fopen so the peer address can be recorded; records the URL and outcome.
// Both return their errors in the result instead of throwing.
declare(strict_types=1);

namespace NexaLink;

final class Clients
{
    public const MAX_BYTES = 2097152;

    /**
     * @return array{status:int, headers:array, body:string, primary_ip:string, primary_port:int, effective_url:string,
     *               errno:int, error:string, content_type:string, truncated:bool}
     */
    public static function curl(string $url, array $opts, Context $ctx): array
    {
        $maxBytes = self::MAX_BYTES;
        $body = '';
        $truncated = false;
        $headers = [];
        $c = curl_init();
        $defaults = [
            CURLOPT_URL => $url,
            CURLOPT_NOPROXY => '*',
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_TIMEOUT => 10,
            CURLOPT_NOSIGNAL => true,
            CURLOPT_USERAGENT => 'NexaLink-Media/5.1 curl/' . curl_version()['version'],
            CURLOPT_HEADERFUNCTION => static function ($ch, string $line) use (&$headers): int {
                $text = rtrim($line, "\r\n");
                if (stripos($text, 'HTTP/') === 0) {
                    $headers = [];
                } elseif (str_contains($text, ':')) {
                    [$k, $v] = explode(':', $text, 2);
                    $headers[strtolower(trim($k))] = trim($v);
                }
                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION => static function ($ch, string $data) use (&$body, &$truncated, $maxBytes): int {
                if (strlen($body) + strlen($data) > $maxBytes) {
                    $body .= substr($data, 0, max(0, $maxBytes - strlen($body)));
                    $truncated = true;
                    return 0;
                }
                $body .= $data;
                return strlen($data);
            },
        ];
        unset($opts[CURLOPT_RETURNTRANSFER]);      // the write function collects the body either way
        curl_setopt_array($c, $opts + $defaults);
        if (isset($opts[CURLOPT_URL])) {
            $url = (string) $opts[CURLOPT_URL];
        }
        curl_exec($c);
        $errno = curl_errno($c);
        $result = [
            'status' => (int) curl_getinfo($c, CURLINFO_RESPONSE_CODE),
            'headers' => $headers,
            'body' => $body,
            'primary_ip' => (string) curl_getinfo($c, CURLINFO_PRIMARY_IP),
            'primary_port' => (int) curl_getinfo($c, CURLINFO_PRIMARY_PORT),
            'effective_url' => (string) (curl_getinfo($c, CURLINFO_EFFECTIVE_URL) ?: $url),
            'errno' => ($truncated && $errno === CURLE_WRITE_ERROR) ? 0 : $errno,
            'error' => ($truncated && $errno === CURLE_WRITE_ERROR) ? '' : curl_error($c),
            'content_type' => (string) (curl_getinfo($c, CURLINFO_CONTENT_TYPE) ?? ''),
            'truncated' => $truncated,
        ];
        curl_close($c);
        $parsed = parse_url($result['effective_url']) ?: [];
        $ctx->record(['client' => 'curl', 'url' => substr($url, 0, 512), 'effective_url' => substr($result['effective_url'], 0, 512),
            'host' => $parsed['host'] ?? null, 'port' => $parsed['port'] ?? null,
            'connected' => $result['primary_ip'] !== '' ? $result['primary_ip'] : null,
            'connected_port' => $result['primary_port'] ?: null, 'status' => $result['status'] ?: null,
            'error' => $result['error'] !== '' ? $result['error'] : null, 'error_code' => $result['errno'] ?: null]);
        return $result;
    }

    /**
     * @return array{ok:bool, status:int, headers:array, body:string, connected:?string, error:string}
     */
    public static function fileGetContents(string $url, Context $ctx, array $contextOptions = []): array
    {
        $context = stream_context_create($contextOptions + [
            'http' => ['timeout' => 10, 'ignore_errors' => true, 'user_agent' => 'NexaLink-Media/5.1 PHP'],
        ]);
        error_clear_last();
        $result = ['ok' => false, 'status' => 0, 'headers' => [], 'body' => '', 'connected' => null, 'error' => ''];
        $fp = @fopen($url, 'rb', false, $context);
        if ($fp === false) {
            $result['error'] = error_get_last()['message'] ?? 'failed to open stream';
        } else {
            $peer = @stream_socket_get_name($fp, true);
            if (is_string($peer) && $peer !== '') {
                $result['connected'] = preg_replace('/:\d+$/', '', $peer);
                $result['connected'] = trim((string) $result['connected'], '[]');
            }
            $data = stream_get_contents($fp, self::MAX_BYTES);
            $result['body'] = $data === false ? '' : $data;
            $result['ok'] = $data !== false;
            fclose($fp);
            $raw = function_exists('http_get_last_response_headers') ? (http_get_last_response_headers() ?? []) : [];
            foreach ($raw as $line) {
                if (preg_match('~^HTTP/\S+\s+(\d{3})~', $line, $m)) {
                    $result['status'] = (int) $m[1];
                    $result['headers'] = [];
                } elseif (str_contains($line, ':')) {
                    [$k, $v] = explode(':', $line, 2);
                    $result['headers'][strtolower(trim($k))] = trim($v);
                }
            }
        }
        $parsed = parse_url($url) ?: [];
        $ctx->record(['client' => 'file_get_contents', 'url' => substr($url, 0, 512),
            'scheme' => strtolower($parsed['scheme'] ?? ''), 'host' => $parsed['host'] ?? null, 'port' => $parsed['port'] ?? null,
            'connected' => $result['connected'], 'status' => $result['status'] ?: null,
            'error' => $result['error'] !== '' ? $result['error'] : null]);
        return $result;
    }
}
