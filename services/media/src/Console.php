<?php
// The media service's loopback console (127.0.0.1:8081): an internal page a developer left on, never published.
declare(strict_types=1);

namespace NexaLink\Media;

use NexaLink\Request;
use NexaLink\Response;

final class Console
{
    private array $slots = [];

    public function apply(array $slots): void
    {
        foreach ($slots as $k => $v) {
            $this->slots[(string) $k] = (string) $v;
        }
    }

    private function v(string $name): string
    {
        return htmlspecialchars($this->slots[$name] ?? 'not set', ENT_QUOTES);
    }

    public function handle(Request $req): Response
    {
        $page = fn (string $title, string $body) => Response::text("<!doctype html><html><head><title>$title</title></head>"
            . "<body><h1>$title</h1>$body<p><small>media-svc console · loopback only</small></p></body></html>", 200,
            'text/html; charset=utf-8');
        return match ($req->path) {
            '/', '/index.html' => $page('Media service console', '<ul><li><a href="/cdn">CDN signing</a></li>'
                . '<li><a href="/watermark">Watermark settings</a></li><li><a href="/status">Status</a></li></ul>'),
            '/cdn' => $page('CDN signing', '<p>Image CDN signing key: <code>' . $this->v('media.console.cdn_signing_key') . '</code></p>'),
            '/watermark' => $page('Watermark settings', '<p>Watermark secret: <code>' . $this->v('media.console.watermark_secret') . '</code></p>'),
            '/status' => Response::json(['ok' => true, 'service' => 'media', 'queue' => 0]),
            default => Response::text('not found', 404),
        };
    }
}
