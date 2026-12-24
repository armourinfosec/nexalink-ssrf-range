<?php
// The media service's runtime configuration file, named by MEDIA_CONFIG (/run/nexalink/media.ini). It holds the
// cache account the media service uses for its per-workspace media keys; the password changes at every reset.
declare(strict_types=1);

use NexaLink\Worker;

const MEDIA_CONFIG_SLOT = 'media.file.media_redis_password';

function media_config_path(): string
{
    return getenv('MEDIA_CONFIG') ?: '/run/nexalink/media.ini';
}

function media_config_write(string $password): void
{
    $path = media_config_path();
    $text = "; media-svc runtime configuration\n"
        . "[service]\nname = media\ncdn_origin = http://cdn.brightpixel.example\nmax_image_bytes = 2097152\n\n"
        . "[cache]\n; per-workspace media keys (nexalink.vault.<workspace>.media_key)\nhost = cache.nexalink.internal\n"
        . "port = 6379\nuser = media\npassword = $password\n";
    $tmp = $path . '.tmp';
    if (@file_put_contents($tmp, $text) !== false) {
        @chmod($tmp, 0640);
        @rename($tmp, $path);
    }
}

return function (Worker $worker): void {
    if (!is_file(media_config_path())) {
        media_config_write('');
    }
    $worker->seedHooks[] = function (array $slots): void {
        if (array_key_exists(MEDIA_CONFIG_SLOT, $slots)) {
            media_config_write((string) $slots[MEDIA_CONFIG_SLOT]);
        }
    };
};
