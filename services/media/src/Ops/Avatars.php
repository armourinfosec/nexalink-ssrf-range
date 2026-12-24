<?php
// Profile pictures: "Avatar from URL" on the profile page, the old and new avatar fetch endpoints of the REST API,
// and PUT /api/v2/me/avatar.
declare(strict_types=1);

use NexaLink\Clients;
use NexaLink\Context;
use NexaLink\FetchRefused;
use NexaLink\Media\Images;
use NexaLink\OpError;
use NexaLink\SafeFetch;
use NexaLink\Worker;

return function (Worker $worker): void {
    // @region flt-05-internal-dns-name-vulnerable
    // Settings → Profile → Avatar from URL. IP literals are checked with filter_var; names are only checked by
    // their spelling, so a public-looking name that resolves to an internal address passes.
    $profileVulnerable = function (Context $ctx, array $p): array {
        $url = Images::url($p);
        $parts = parse_url($url) ?: [];
        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        $host = strtolower(trim((string) ($parts['host'] ?? ''), '[]'));
        if (!in_array($scheme, ['http', 'https'], true) || $host === '') {
            throw new OpError('Enter an http:// or https:// image address.', 'invalid');
        }
        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
                throw new OpError('Images from private or reserved addresses are not allowed.', 'invalid');
            }
        } elseif (!str_contains($host, '.') || str_ends_with($host, '.internal')) {
            throw new OpError('Images from internal hosts are not allowed.', 'invalid');
        }
        $r = Clients::curl($url, [CURLOPT_PROTOCOLS_STR => 'http,https'], $ctx);
        if ($err = Images::curlFailure($r)) {
            throw $err;
        }
        if (!Images::isImage($r['content_type'])) {
            throw Images::unsupportedWithExcerpt($r['content_type'], $r['body']);
        }
        return Images::result($url, $r['content_type'], $r['body']);
    };
    // @endregion flt-05-internal-dns-name-vulnerable

    // @region flt-05-internal-dns-name-secure
    // R2–R4 in SafeFetch: every address the name resolves to is classified, and the connection is pinned to the
    // checked address (CURLOPT_RESOLVE, CURLOPT_PREREQFUNCTION).
    $profileSecure = function (Context $ctx, array $p): array {
        return Images::safeImage($ctx, Images::url($p));
    };
    // @endregion flt-05-internal-dns-name-secure
    $worker->labOp('profile.avatar_from_url', 'flt-05-internal-dns-name', $profileVulnerable, $profileSecure);

    // The documented v2 endpoint always had the destination policy.
    $v2 = function (Context $ctx, array $p): array {
        $url = Images::url($p);
        try {
            $r = SafeFetch::fetch($url, 'GET', [], null, 'generic', null, $ctx);
        } catch (FetchRefused) {
            throw new OpError(SafeFetch::USER_MESSAGE, 'refused');
        }
        if ($r['status'] < 200 || $r['status'] > 299) {
            throw new OpError(SafeFetch::USER_MESSAGE, 'upstream');
        }
        $type = (string) ($r['headers']['content-type'] ?? '');
        if (!Images::isImage($type)) {
            throw Images::unsupported();
        }
        return Images::result($url, $type, $r['body']);
    };
    $worker->baselineOp('api.v2.avatar_fetch', $v2);

    // @region rest-02-v1-avatar-vulnerable
    // GET /api/v1/avatar/fetch: the original handler, kept for old mobile clients. No destination check at all, and
    // a file that is not an image is quoted back in the error.
    $v1Vulnerable = function (Context $ctx, array $p): array {
        $url = Images::url($p);
        $r = Clients::curl($url, [], $ctx);
        if ($err = Images::curlFailure($r)) {
            throw $err;
        }
        if (!Images::isImage($r['content_type'])) {
            throw Images::unsupportedWithExcerpt($r['content_type'], $r['body']);
        }
        return Images::result($url, $r['content_type'], $r['body']);
    };
    // @endregion rest-02-v1-avatar-vulnerable

    // @region rest-02-v1-avatar-secure
    // Both versions run the same SafeFetch operation.
    $v1Secure = $v2;
    // @endregion rest-02-v1-avatar-secure
    $worker->labOp('api.v1.avatar_fetch', 'rest-02-v1-avatar', $v1Vulnerable, $v1Secure);

    // @region rest-vh-03-redirect-to-gopher-vulnerable
    // PUT /api/v2/me/avatar. Layered: the scheme must be http(s); the first URL is resolved, checked and pinned;
    // the final answer must be an image. The redirect list was widened to "all" for an old CDN that redirected to
    // ftp, and the protocol list was left at its default, so libcurl follows a 302 to any scheme it speaks.
    $meVulnerable = function (Context $ctx, array $p): array {
        $url = Images::url($p);
        $scheme = strtolower((string) (parse_url($url, PHP_URL_SCHEME) ?? ''));
        if (!in_array($scheme, ['http', 'https'], true)) {
            throw new OpError('source.url must be an http or https URL.', 'invalid');
        }
        try {
            $checked = SafeFetch::checkUrl($url);
        } catch (FetchRefused) {
            throw new OpError('source.url points to an address that is not allowed.', 'invalid');
        }
        $r = Clients::curl($checked['parts']['url'], [
            CURLOPT_RESOLVE => [Images::pin($checked)],
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS => 3,
            CURLOPT_REDIR_PROTOCOLS_STR => 'all',
        ], $ctx);
        if ($r['errno'] !== 0) {
            throw new OpError('The source could not be downloaded.', 'network');
        }
        if (!Images::isImage($r['content_type'])) {
            throw new OpError('The source is not an image.', 'unsupported');
        }
        return Images::result($url, $r['content_type'], $r['body']);
    };
    // @endregion rest-vh-03-redirect-to-gopher-vulnerable

    // @region rest-vh-03-redirect-to-gopher-secure
    // R5 (CURLOPT_PROTOCOLS_STR and CURLOPT_REDIR_PROTOCOLS_STR both "http,https") and R6 (redirects by hand, every
    // Location checked again) in SafeFetch.
    $meSecure = function (Context $ctx, array $p): array {
        $url = Images::url($p);
        try {
            $r = SafeFetch::fetch($url, 'GET', [], null, 'image', null, $ctx);
        } catch (FetchRefused) {
            throw new OpError(SafeFetch::USER_MESSAGE, 'refused');
        }
        if ($r['status'] < 200 || $r['status'] > 299) {
            throw new OpError('The source could not be downloaded.', 'network');
        }
        return Images::result($url, (string) ($r['headers']['content-type'] ?? ''), $r['body']);
    };
    // @endregion rest-vh-03-redirect-to-gopher-secure
    $worker->labOp('api.me.avatar', 'rest-vh-03-redirect-to-gopher', $meVulnerable, $meSecure);
};
