<?php
function store_user($user, $password) {
    // ruleid: php-password-fast-hash, php-weak-hash
    $user['hash'] = md5($password);
    // ruleid: php-password-fast-hash
    $user['sha'] = hash('sha256', $password);
    // ok: php-password-fast-hash
    $user['hash'] = password_hash($password, PASSWORD_DEFAULT);
    // ruleid: php-weak-hash
    $etag = sha1($user['bio']);
    // ok: php-weak-hash
    $digest = hash('sha256', $user['bio']);
    // ruleid: php-insecure-random, php-weak-hash
    $resetToken = md5(uniqid(mt_rand(), true));
    // ok: php-insecure-random
    $apiToken = bin2hex(random_bytes(32));
    // ok: php-insecure-random
    $delay = mt_rand(1, 5);
    return [$user, $etag, $digest, $resetToken, $apiToken, $delay];
}

function encrypt_legacy($data, $key, $iv) {
    // ruleid: php-weak-cipher
    $ecb = openssl_encrypt($data, 'aes-128-ecb', $key);
    // ruleid: php-weak-cipher
    $des = openssl_encrypt($data, 'des-ede3-cbc', $key, 0, $iv);
    // ok: php-weak-cipher
    $gcm = openssl_encrypt($data, 'aes-256-gcm', $key, 0, $iv, $tag);
    return [$ecb, $des, $gcm];
}

function fetch_remote($url) {
    // ruleid: php-tls-verification-disabled
    $context = stream_context_create(['ssl' => ['verify_peer' => false, 'verify_peer_name' => false]]);
    // ok: php-tls-verification-disabled
    $verified = stream_context_create(['ssl' => ['verify_peer' => true, 'cafile' => '/etc/ssl/ca.pem']]);
    return file_get_contents($url, false, $context) . file_get_contents($url, false, $verified);
}

function parse_xml($xml) {
    // ruleid: php-xml-external-entities
    $doc = simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NOENT);
    // ok: php-xml-external-entities
    $safe = simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NONET);
    return [$doc, $safe];
}

// ruleid: php-display-errors
ini_set('display_errors', '1');
// ok: php-display-errors
ini_set('display_errors', '0');

// ruleid: php-cookie-insecure
setcookie('sid', session_id(), ['expires' => 0, 'secure' => false, 'httponly' => true]);
// ok: php-cookie-insecure
setcookie('sid', session_id(), ['expires' => 0, 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
