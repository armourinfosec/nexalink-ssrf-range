<?php
// Fixture source for the academy's code view.

// @region gql-ins-01-vulnerable
function attachMedia(string $url): array {
    $ch = curl_init($url);
    curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true);
    $body = curl_exec($ch);
    return ['ok' => $body !== false];
}
// @endregion gql-ins-01-vulnerable

// @region gql-ins-01-secure
function attachMediaSecure(string $url): array {
    $result = SafeFetch::get($url, ['purpose' => 'media']);
    return ['ok' => $result->ok()];
}
// @endregion gql-ins-01-secure
