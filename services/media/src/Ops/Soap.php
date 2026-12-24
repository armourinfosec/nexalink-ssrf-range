<?php
// The back ends of the SOAP MediaService (/soap/MediaService): ImportImage, FetchRemote and the asynchronous
// ImportFromUrl, whose result goes to the caller's WS-Addressing ReplyTo.
declare(strict_types=1);

use NexaLink\Clients;
use NexaLink\Context;
use NexaLink\FetchRefused;
use NexaLink\Media\Images;
use NexaLink\OpError;
use NexaLink\SafeFetch;
use NexaLink\Worker;

const MEDIA_SOAP_NS = 'urn:nexalink:media';
const MEDIA_WSA_NS = 'http://www.w3.org/2005/08/addressing';
const MEDIA_WSA_ANONYMOUS = ['http://www.w3.org/2005/08/addressing/anonymous', 'http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous'];
const MEDIA_REMOTE_DENY = ['localhost', 'localdomain', 'local', 'internal'];

return function (Worker $worker): void {
    // @region soap-04-character-references-vulnerable
    // ImportImage. The address check is the web tier's filter on the raw request text; once the XML parser has
    // decoded character references and CDATA, the worker fetches the parsed SourceUrl as it is.
    $importVulnerable = function (Context $ctx, array $p): array {
        $url = Images::url($p);
        $r = Clients::curl($url, [], $ctx);
        if ($err = Images::curlFailure($r)) {
            throw $err;
        }
        if (!Images::isImage($r['content_type'])) {
            throw Images::unsupportedWithExcerpt($r['content_type'], $r['body']);
        }
        return Images::result($url, $r['content_type'], $r['body']) + ['sha256' => hash('sha256', $r['body'])];
    };
    // @endregion soap-04-character-references-vulnerable

    // @region soap-04-character-references-secure
    // The decision is made on the parsed, resolved address by SafeFetch (R1–R4); the raw-text filter is gone.
    $importSecure = function (Context $ctx, array $p): array {
        $url = Images::url($p);
        $r = Images::safe($ctx, $url, 'image');
        return Images::result($url, (string) ($r['headers']['content-type'] ?? ''), $r['body'])
            + ['sha256' => hash('sha256', $r['body'])];
    };
    // @endregion soap-04-character-references-secure
    $worker->labOp('soap.media.import_image', 'soap-04-character-references', $importVulnerable, $importSecure);

    $remoteResult = function (string $url, string $contentType, string $body): array {
        return ['source_url' => $url, 'content_type' => Images::mime($contentType) ?: 'application/octet-stream',
            'bytes' => strlen($body), 'content_b64' => base64_encode($body), 'sha256' => hash('sha256', $body)];
    };

    // @region soap-vh-02-single-slash-vulnerable
    // FetchRemote. Layered: the web tier's raw-XML rules, then here parse_url, http(s) only, filter_var on IP-literal
    // hosts, a denylist and a resolution check (pinned) for names. All of it hangs off parse_url's host: a URL with
    // no host for parse_url ("http:/127.0.0.1:8081/") skips every check, and libcurl still finds a host in it.
    $remoteVulnerable = function (Context $ctx, array $p) use ($remoteResult): array {
        $url = Images::url($p);
        $parts = parse_url($url);
        if ($parts === false) {
            throw new OpError('SourceUrl is not a valid URL.', 'invalid');
        }
        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        if (!in_array($scheme, ['http', 'https'], true)) {
            throw new OpError('Only http and https sources can be fetched.', 'invalid');
        }
        $opts = [CURLOPT_PROTOCOLS_STR => 'http,https'];
        $host = isset($parts['host']) ? strtolower(trim($parts['host'], '[]')) : '';
        if ($host !== '') {
            $flags = FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE;
            if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
                if (filter_var($host, FILTER_VALIDATE_IP, $flags) === false) {
                    throw new OpError('SourceUrl points to a private or reserved address.', 'invalid');
                }
            } else {
                foreach (MEDIA_REMOTE_DENY as $denied) {
                    if ($host === $denied || str_ends_with($host, ".$denied")) {
                        throw new OpError('SourceUrl points to an internal host.', 'invalid');
                    }
                }
                if (!str_contains($host, '.') || preg_match('/^(?:[0-9.]+|0x[0-9a-f.x]*)$/i', $host)) {
                    throw new OpError('SourceUrl points to an internal host.', 'invalid');
                }
                $addresses = gethostbynamel($host) ?: [];
                if (!$addresses) {
                    throw new OpError('SourceUrl could not be resolved.', 'invalid');
                }
                foreach ($addresses as $address) {
                    if (filter_var($address, FILTER_VALIDATE_IP, $flags) === false) {
                        throw new OpError('SourceUrl points to a private or reserved address.', 'invalid');
                    }
                }
                $port = (int) ($parts['port'] ?? ($scheme === 'https' ? 443 : 80));
                $opts[CURLOPT_RESOLVE] = ["$host:$port:{$addresses[0]}"];
            }
        }
        $r = Clients::curl($url, $opts, $ctx);
        if ($err = Images::curlFailure($r)) {
            throw $err;
        }
        if (!Images::isImage($r['content_type'])) {
            $ctx->output(Images::text($r['body'], 65536));
        }
        return $remoteResult($url, $r['content_type'], $r['body']);
    };
    // @endregion soap-vh-02-single-slash-vulnerable

    // @region soap-vh-02-single-slash-secure
    // R1 in SafeFetch: one strict parser decides scheme, host and port, and the request is rebuilt from those parts;
    // "http:/host" is not an absolute URL there. R2–R4 then classify and pin the address.
    $remoteSecure = function (Context $ctx, array $p) use ($remoteResult): array {
        $url = Images::url($p);
        $r = Images::safe($ctx, $url, 'generic');
        return $remoteResult($url, (string) ($r['headers']['content-type'] ?? ''), $r['body']);
    };
    // @endregion soap-vh-02-single-slash-secure
    $worker->labOp('soap.media.fetch_remote', 'soap-vh-02-single-slash', $remoteVulnerable, $remoteSecure);

    // The asynchronous result of ImportFromUrl, as a SOAP 1.1 message to the ReplyTo address.
    $replyEnvelope = function (array $p, array $result, string $excerpt) {
        $e = static fn ($v) => htmlspecialchars((string) $v, ENT_XML1 | ENT_QUOTES | ENT_SUBSTITUTE);
        $body = '<m:ImportFromUrlResult xmlns:m="' . MEDIA_SOAP_NS . '"><m:ImportId>' . $e($p['import_id'] ?? '')
            . '</m:ImportId><m:SourceUrl>' . $e($p['url'] ?? '') . '</m:SourceUrl><m:Status>' . $e($result['status'])
            . '</m:Status>' . ($result['content_type'] !== '' ? '<m:ContentType>' . $e($result['content_type']) . '</m:ContentType>' : '')
            . '<m:Size>' . (int) $result['bytes'] . '</m:Size>'
            . ($result['reason'] !== '' ? '<m:Reason>' . $e($result['reason']) . '</m:Reason>' : '')
            . ($excerpt !== '' ? '<m:Excerpt>' . $e($excerpt) . '</m:Excerpt>' : '') . '</m:ImportFromUrlResult>';
        $relates = (string) ($p['message_id'] ?? '');
        return '<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" '
            . 'xmlns:wsa="' . MEDIA_WSA_NS . '"><soap:Header><wsa:Action>' . MEDIA_SOAP_NS . '/ImportFromUrlResult</wsa:Action>'
            . ($relates !== '' ? '<wsa:RelatesTo>' . $e($relates) . '</wsa:RelatesTo>' : '')
            . '<wsa:To>' . $e($p['reply_to'] ?? '') . '</wsa:To></soap:Header><soap:Body>' . $body . '</soap:Body></soap:Envelope>';
    };
    $replyHeaders = ['Content-Type: text/xml; charset=utf-8', 'SOAPAction: "' . MEDIA_SOAP_NS . '/ImportFromUrlResult"'];
    $replyTo = static function (array $p): string {
        $to = trim((string) ($p['reply_to'] ?? ''));
        return in_array($to, MEDIA_WSA_ANONYMOUS, true) ? '' : $to;
    };

    // @region soap-ins-03-replyto-vault-vulnerable
    // ImportFromUrl. The source check is correct, but only for http(s) URLs: file:// and gopher:// skip it. The
    // result, with the start of anything that is not an image, is POSTed to whatever wsa:ReplyTo the caller sent.
    $asyncVulnerable = function (Context $ctx, array $p) use ($replyEnvelope, $replyHeaders, $replyTo): array {
        $url = Images::url($p);
        $to = $replyTo($p);
        $scheme = strtolower((string) (parse_url($url, PHP_URL_SCHEME) ?? ''));
        $opts = [];
        if (in_array($scheme, ['http', 'https'], true)) {
            try {
                $checked = SafeFetch::checkUrl($url);
            } catch (FetchRefused) {
                throw new OpError('The source address is not allowed.', 'invalid');
            }
            $opts[CURLOPT_RESOLVE] = [Images::pin($checked)];
        }
        $r = Clients::curl($url, $opts, $ctx);
        $excerpt = '';
        $result = ['status' => 'completed', 'content_type' => Images::mime($r['content_type']), 'bytes' => strlen($r['body']),
            'reason' => ''];
        if ($r['errno'] !== 0) {
            $result['status'] = 'failed';
            $result['reason'] = "The source could not be downloaded (curl error {$r['errno']}).";
        } elseif (!Images::isImage($r['content_type'])) {
            $result['status'] = 'failed';
            $result['reason'] = sprintf('Unsupported image (%s, %s bytes).', $result['content_type'] ?: 'unknown type',
                Images::size($result['bytes']));
            $excerpt = Images::text($r['body']);
        }
        $delivered = false;
        if ($to !== '') {
            $envelope = $replyEnvelope($p, $result, $excerpt);
            $d = Clients::curl($to, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => $envelope, CURLOPT_HTTPHEADER => $replyHeaders], $ctx);
            $delivered = $d['errno'] === 0 && $d['status'] >= 200 && $d['status'] < 300;
            if ($delivered) {
                $ctx->output($envelope);
            }
        }
        return $result + ['delivered' => $delivered, 'reply_to' => $to];
    };
    // @endregion soap-ins-03-replyto-vault-vulnerable

    // @region soap-ins-03-replyto-vault-secure
    // R9: a ReplyTo is only used when it is one of the workspace's registered, verified endpoints (checked in this
    // job, before anything is fetched); R5: the source goes through SafeFetch, so file:// and gopher:// never reach
    // the wire. Results quote nothing of the source (R8).
    $asyncSecure = function (Context $ctx, array $p) use ($replyEnvelope, $replyHeaders, $replyTo): array {
        $url = Images::url($p);
        $to = $replyTo($p);
        $registered = array_values(array_filter(array_map('strval', (array) ($p['registered_endpoints'] ?? []))));
        if ($to !== '' && !in_array($to, $registered, true)) {
            throw new OpError('The ReplyTo address is not a registered endpoint of this workspace.', 'refused');
        }
        $r = Images::safe($ctx, $url, 'image');
        $type = Images::mime((string) ($r['headers']['content-type'] ?? ''));
        $result = ['status' => 'completed', 'content_type' => $type, 'bytes' => strlen($r['body']), 'reason' => ''];
        $delivered = false;
        if ($to !== '') {
            Images::safe($ctx, $to, 'generic', 'POST', ['Content-Type' => 'text/xml; charset=utf-8',
                'SOAPAction' => '"' . MEDIA_SOAP_NS . '/ImportFromUrlResult"'], $replyEnvelope($p, $result, ''));
            $delivered = true;
        }
        return $result + ['delivered' => $delivered, 'reply_to' => $to];
    };
    // @endregion soap-ins-03-replyto-vault-secure
    $worker->labOp('soap.media.import_async', 'soap-ins-03-replyto-vault', $asyncVulnerable, $asyncSecure);
};
