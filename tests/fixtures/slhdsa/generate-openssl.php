<?php

declare(strict_types=1);

function pem(string $type, string $der): string
{
    return "-----BEGIN {$type}-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END {$type}-----\n";
}

$path = __DIR__ . '/openssl.json';
$vectors = json_decode(file_get_contents($path), true, 512, \JSON_THROW_ON_ERROR);
foreach ($vectors as $index => $vector) {
    $oid = $vector['key']['alg'] === 'SLH-DSA-SHA2-128s' ? '14' : '1a';
    $privateKey = base64_decode(strtr($vector['key']['priv'], '-_', '+/'), true);
    $publicKey = base64_decode(strtr($vector['key']['pub'], '-_', '+/'), true);
    $privatePem = pem('PRIVATE KEY', hex2bin('3052020100300b06096086480165030403' . $oid . '0440') . $privateKey);
    $publicPem = pem('PUBLIC KEY', hex2bin('3030300b06096086480165030403' . $oid . '032100') . $publicKey);
    $message = hex2bin($vector['message']);
    $signature = '';
    if (! openssl_sign($message, $signature, $privatePem, 0)
        || openssl_verify($message, $signature, $publicPem, 0) !== 1) {
        throw new RuntimeException('An OpenSSL runtime with SLH-DSA support is required.');
    }
    $vectors[$index]['signature'] = bin2hex($signature);
}
file_put_contents($path, json_encode($vectors, \JSON_PRETTY_PRINT | \JSON_UNESCAPED_SLASHES | \JSON_THROW_ON_ERROR) . "\n");
