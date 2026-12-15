<?php
$client = curl_init("https://example.invalid");
// ruleid: php-curl-peer
curl_setopt($client, CURLOPT_SSL_VERIFYPEER, false);
// ruleid: php-curl-peer
curl_setopt($client, CURLOPT_SSL_VERIFYPEER, 0);
// ok: php-curl-peer
curl_setopt($client, CURLOPT_SSL_VERIFYPEER, true);
// ruleid: php-curl-host
curl_setopt($client, CURLOPT_SSL_VERIFYHOST, 0);
// ok: php-curl-host
curl_setopt($client, CURLOPT_SSL_VERIFYHOST, 2);
