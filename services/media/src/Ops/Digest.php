<?php
// The weekly digest e-mail: new members with their avatars inlined as data: URIs, so that mail clients that block
// remote images still show faces. Admin → Weekly digest → Weekly digest preview.
declare(strict_types=1);

use NexaLink\Clients;
use NexaLink\Context;
use NexaLink\Media\Images;
use NexaLink\Worker;

const MEDIA_DIGEST_MAX_MEMBERS = 25;

return function (Worker $worker): void {
    $render = function (array $p, array $avatars): array {
        $e = static fn ($v) => htmlspecialchars((string) $v, ENT_QUOTES | ENT_SUBSTITUTE);
        $rows = '';
        foreach (array_slice((array) ($p['members'] ?? []), 0, MEDIA_DIGEST_MAX_MEMBERS) as $i => $m) {
            $m = (array) $m;
            $face = isset($avatars[$i])
                ? '<img src="' . $e($avatars[$i]) . '" width="40" height="40" alt="" style="border-radius:50%">'
                : '<span style="display:inline-block;width:40px;height:40px;border-radius:50%;background:#1f8f3a;color:#fff;'
                  . 'text-align:center;line-height:40px;font-weight:600">' . $e(mb_strtoupper(mb_substr((string) ($m['name'] ?? '?'), 0, 1))) . '</span>';
            $rows .= '<tr><td style="padding:6px 12px 6px 0">' . $face . '</td><td><strong>' . $e($m['name'] ?? '')
                . '</strong><br><span style="color:#5b6670">' . $e(ucfirst((string) ($m['role'] ?? 'member'))) . ' · '
                . $e($m['email'] ?? '') . '</span></td></tr>';
        }
        $stats = (array) ($p['stats'] ?? []);
        $html = '<div style="font-family:system-ui,sans-serif;max-width:560px;color:#1d2328">'
            . '<p style="color:#5b6670;margin:0">Week ' . $e($p['week'] ?? '') . '</p>'
            . '<h1 style="font-size:22px;margin:4px 0 16px">Your week at ' . $e($p['workspace'] ?? '') . '</h1>'
            . '<p>' . (int) ($stats['links'] ?? 0) . ' new links · ' . (int) ($stats['collections'] ?? 0) . ' collections · '
            . count((array) ($p['members'] ?? [])) . ' new members</p>'
            . ($rows !== '' ? '<h2 style="font-size:16px">New members</h2><table role="presentation">' . $rows . '</table>'
                : '<p style="color:#5b6670">No new members this week.</p>')
            . '<p style="color:#5b6670;font-size:12px;margin-top:24px">You get this e-mail because you are an admin of '
            . $e($p['workspace'] ?? '') . '.</p></div>';
        return ['html' => $html, 'members' => count((array) ($p['members'] ?? [])), 'inlined' => count($avatars)];
    };

    // @region so-02-digest-avatars-vulnerable
    // The digest builder inlines each member's stored avatar_url with file_get_contents. The CSV import stored the
    // value without fetching it, and the only check here is that it starts with "http".
    $digestVulnerable = function (Context $ctx, array $p) use ($render): array {
        $avatars = [];
        foreach (array_slice((array) ($p['members'] ?? []), 0, MEDIA_DIGEST_MAX_MEMBERS) as $i => $m) {
            $url = trim((string) (((array) $m)['avatar_url'] ?? ''));
            if ($url === '' || !str_starts_with($url, 'http')) {
                continue;
            }
            $r = Clients::fileGetContents($url, $ctx);
            if (!$r['ok'] || $r['body'] === '') {
                continue;
            }
            $type = (string) ($r['headers']['content-type'] ?? 'application/octet-stream');
            if (!Images::isImage($type)) {
                $ctx->output(Images::text($r['body'], 65536));
            }
            $avatars[$i] = Images::dataUri($type, $r['body']);
        }
        return $render($p, $avatars);
    };
    // @endregion so-02-digest-avatars-vulnerable

    // @region so-02-digest-avatars-secure
    // R9: a stored URL is checked again when it is used. Every avatar goes through SafeFetch (image types only);
    // file_get_contents is never given a URL.
    $digestSecure = function (Context $ctx, array $p) use ($render): array {
        $avatars = [];
        foreach (array_slice((array) ($p['members'] ?? []), 0, MEDIA_DIGEST_MAX_MEMBERS) as $i => $m) {
            $url = trim((string) (((array) $m)['avatar_url'] ?? ''));
            if ($url === '') {
                continue;
            }
            $avatars[$i] = Images::safeImage($ctx, $url)['data_uri'];
        }
        return $render($p, $avatars);
    };
    // @endregion so-02-digest-avatars-secure
    $worker->labOp('digest.preview', 'so-02-digest-avatars', $digestVulnerable, $digestSecure);
};
