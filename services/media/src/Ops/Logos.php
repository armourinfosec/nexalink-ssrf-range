<?php
// Workspace branding: "Logo from CDN" on the workspace settings page and the workspace icon of the GraphQL API.
declare(strict_types=1);

use NexaLink\Clients;
use NexaLink\Context;
use NexaLink\FetchRefused;
use NexaLink\Media\Images;
use NexaLink\OpError;
use NexaLink\SafeFetch;
use NexaLink\Worker;

const MEDIA_LOGO_CDN = 'cdn.brightpixel.example';

return function (Worker $worker): void {
    // @region flt-06-userinfo-prefix-vulnerable
    // Settings → Workspace → Logo from CDN. Logos may only come from the brand CDN, checked as a string prefix of
    // the URL: "http://cdn.brightpixel.example@127.0.0.1:8081/" and "http://cdn.brightpixel.example.<anything>/"
    // both start with it.
    $logoVulnerable = function (Context $ctx, array $p): array {
        $url = Images::url($p);
        if (!str_starts_with($url, 'http://' . MEDIA_LOGO_CDN)) {
            throw new OpError('Logos must come from the Brightpixel CDN (http://' . MEDIA_LOGO_CDN . '/…).', 'invalid');
        }
        $r = Clients::curl($url, [], $ctx);
        if ($err = Images::curlFailure($r)) {
            throw $err;
        }
        if (!Images::isImage($r['content_type'])) {
            throw Images::unsupportedWithExcerpt($r['content_type'], $r['body']);
        }
        return Images::result($url, $r['content_type'], $r['body']);
    };
    // @endregion flt-06-userinfo-prefix-vulnerable

    // @region flt-06-userinfo-prefix-secure
    // R1: one strict parser (userinfo refused), the CDN rule compared with the parsed host, then R2–R4.
    $logoSecure = function (Context $ctx, array $p): array {
        $url = Images::url($p);
        try {
            $checked = SafeFetch::checkUrl($url);
        } catch (FetchRefused) {
            throw new OpError(SafeFetch::USER_MESSAGE, 'refused');
        }
        if ($checked['parts']['host'] !== MEDIA_LOGO_CDN) {
            throw new OpError('Logos must come from the Brightpixel CDN (http://' . MEDIA_LOGO_CDN . '/…).', 'refused');
        }
        return Images::safeImage($ctx, $url);
    };
    // @endregion flt-06-userinfo-prefix-secure
    $worker->labOp('workspace.logo_from_cdn', 'flt-06-userinfo-prefix', $logoVulnerable, $logoSecure);

    // @region gql-06-json-settings-vulnerable
    // workspace { iconPng }: the icon URL was stored by importWorkspaceSettings inside a JSON scalar, which no input
    // type validated, and the resolver fetches it as it is and base64-encodes whatever came back.
    $iconVulnerable = function (Context $ctx, array $p): array {
        $url = Images::url($p);
        $r = Clients::curl($url, [], $ctx);
        if ($r['errno'] !== 0) {
            throw new OpError("The workspace icon could not be downloaded (curl error {$r['errno']}).", 'network');
        }
        if (!Images::isImage($r['content_type'])) {
            $ctx->output(Images::text($r['body'], 65536));
        }
        return Images::result($url, $r['content_type'], $r['body']);
    };
    // @endregion gql-06-json-settings-vulnerable

    // @region gql-06-json-settings-secure
    // R9: the stored URL is checked again at use time, in the resolver's operation, by SafeFetch (image types only).
    $iconSecure = function (Context $ctx, array $p): array {
        return Images::safeImage($ctx, Images::url($p));
    };
    // @endregion gql-06-json-settings-secure
    $worker->labOp('gql.workspace_icon', 'gql-06-json-settings', $iconVulnerable, $iconSecure);
};
