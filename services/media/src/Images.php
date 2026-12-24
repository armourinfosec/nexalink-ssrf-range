<?php
// Helpers the media operations share: what counts as an image, data: URIs, the messages the media service has
// always shown, and the one way the patched operations turn a policy refusal into an error.
declare(strict_types=1);

namespace NexaLink\Media;

use NexaLink\Context;
use NexaLink\FetchRefused;
use NexaLink\OpError;
use NexaLink\SafeFetch;

final class Images
{
    /** How much of a response that is not an image the media service quotes back. */
    public const EXCERPT = 1024;
    public const MAX_STORED = 262144;

    public static function mime(string $contentType): string
    {
        return strtolower(trim(explode(';', $contentType, 2)[0]));
    }

    public static function isImage(string $contentType): bool
    {
        return str_starts_with(self::mime($contentType), 'image/');
    }

    public static function dataUri(string $contentType, string $body): string
    {
        $type = self::mime($contentType) ?: 'application/octet-stream';
        return "data:$type;base64," . base64_encode($body);
    }

    public static function size(int $bytes): string
    {
        return number_format($bytes);
    }

    /** Printable text of a response: control characters (NUL separators of /proc files and so on) become new lines. */
    public static function text(string $body, int $limit = self::EXCERPT): string
    {
        $text = mb_substr(mb_scrub($body, 'UTF-8'), 0, $limit, 'UTF-8');
        return (string) preg_replace('/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/', "\n", $text);
    }

    /** The media service's long-standing answer to a file that is not an image, quoting the start of it. */
    public static function unsupportedWithExcerpt(string $contentType, string $body): OpError
    {
        $type = self::mime($contentType) ?: 'unknown type';
        return new OpError(sprintf('Unsupported image (%s, %s bytes): %s', $type, self::size(strlen($body)),
            self::text($body)), 'unsupported');
    }

    /** The patched answer: no part of the response is quoted (R8). */
    public static function unsupported(): OpError
    {
        return new OpError('That file is not a supported image.', 'unsupported');
    }

    /** The result every avatar and logo operation hands back to web. */
    public static function result(string $url, string $contentType, string $body): array
    {
        return ['source_url' => $url, 'content_type' => self::mime($contentType), 'bytes' => strlen($body),
            'data_uri' => self::dataUri($contentType, $body)];
    }

    /** A curl result the old media code reports as it always did (status, then the transfer error). */
    public static function curlFailure(array $r): ?OpError
    {
        if ($r['errno'] !== 0) {
            return new OpError("We couldn't download the image (curl error {$r['errno']}: {$r['error']}).", 'network');
        }
        if ($r['status'] !== 0 && ($r['status'] < 200 || $r['status'] > 299)) {
            return new OpError("The image server answered HTTP {$r['status']}.", 'upstream');
        }
        return null;
    }

    /**
     * The patched fetch: SafeFetch (R1–R9) for one URL and one purpose; any refusal ends the job with kind refused.
     * @return array{status:int, headers:array, body:string, url:string, redirects:array, connected:string}
     */
    public static function safe(Context $ctx, string $url, string $purpose = 'image', string $method = 'GET',
                                array $headers = [], ?string $body = null): array
    {
        try {
            $r = SafeFetch::fetch($url, $method, $headers, $body, $purpose, null, $ctx);
        } catch (FetchRefused) {
            throw new OpError(SafeFetch::USER_MESSAGE, 'refused');
        }
        if ($r['status'] < 200 || $r['status'] > 299) {
            throw new OpError(SafeFetch::USER_MESSAGE, 'upstream');
        }
        return $r;
    }

    /** A patched image fetch: an image or the uniform refusal. */
    public static function safeImage(Context $ctx, string $url): array
    {
        $r = self::safe($ctx, $url, 'image');
        return self::result($url, (string) ($r['headers']['content-type'] ?? ''), $r['body']);
    }

    /** CURLOPT_RESOLVE entry pinning host:port to the address that was checked. */
    public static function pin(array $checked): string
    {
        $ip = $checked['ip'];
        return $checked['parts']['host'] . ':' . $checked['parts']['port'] . ':' . (str_contains($ip, ':') ? "[$ip]" : $ip);
    }

    public static function url(array $params, string $key = 'url'): string
    {
        $url = trim((string) ($params[$key] ?? ''));
        if ($url === '') {
            throw new OpError('Enter an image address.', 'invalid');
        }
        if (strlen($url) > 2048) {
            throw new OpError('That address is too long.', 'invalid');
        }
        return $url;
    }
}
