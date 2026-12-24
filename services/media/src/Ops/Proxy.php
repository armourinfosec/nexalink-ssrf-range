<?php
// The image proxy (/media/proxy?url=): link previews show external images through NexaLink so that readers'
// browsers never contact third-party hosts.
declare(strict_types=1);

use NexaLink\Clients;
use NexaLink\Context;
use NexaLink\FetchRefused;
use NexaLink\Media\Images;
use NexaLink\OpError;
use NexaLink\SafeFetch;
use NexaLink\Worker;

return function (Worker $worker): void {
    $relay = function (string $contentType, string $body): array {
        return ['content_type' => Images::mime($contentType), 'bytes' => strlen($body), 'body_b64' => base64_encode($body)];
    };

    // @region sch-03-gopher-http-post-vulnerable
    // The host checks are correct (resolved, classified, pinned) but they only run for http and https URLs: every
    // other scheme libcurl speaks goes straight to curl_exec. gopher:// writes whatever bytes the path holds.
    $proxyVulnerable = function (Context $ctx, array $p) use ($relay): array {
        $url = Images::url($p);
        $scheme = strtolower((string) (parse_url($url, PHP_URL_SCHEME) ?? ''));
        $opts = [];
        if (in_array($scheme, ['http', 'https'], true)) {
            try {
                $checked = SafeFetch::checkUrl($url);
            } catch (FetchRefused) {
                throw new OpError('The image proxy does not fetch from that address.', 'invalid');
            }
            $url = $checked['parts']['url'];
            $opts[CURLOPT_RESOLVE] = [Images::pin($checked)];
        }
        $r = Clients::curl($url, $opts, $ctx);
        if ($r['errno'] !== 0) {
            throw new OpError("The image could not be loaded (curl error {$r['errno']}).", 'network');
        }
        $ctx->output(Images::text($r['body'], 65536));
        return $relay($r['content_type'], $r['body']);
    };
    // @endregion sch-03-gopher-http-post-vulnerable

    // @region sch-03-gopher-http-post-secure
    // R5 in SafeFetch: only http and https reach the wire (CURLOPT_PROTOCOLS_STR and CURLOPT_REDIR_PROTOCOLS_STR),
    // for every URL and every hop; R7: image types only.
    $proxySecure = function (Context $ctx, array $p) use ($relay): array {
        $r = Images::safe($ctx, Images::url($p), 'image');
        return $relay((string) ($r['headers']['content-type'] ?? ''), $r['body']);
    };
    // @endregion sch-03-gopher-http-post-secure
    $worker->labOp('proxy.image', 'sch-03-gopher-http-post', $proxyVulnerable, $proxySecure);
};
