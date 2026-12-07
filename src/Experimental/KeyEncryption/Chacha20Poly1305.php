<?php

declare(strict_types=1);

namespace Jose\Experimental\KeyEncryption;

use Jose\Component\Core\Exception\DecryptionFailedException;
use Jose\Component\Core\Exception\EncryptionFailedException;
use Jose\Component\Core\Exception\InvalidHeaderParameterException;
use Jose\Component\Core\Exception\InvalidKeyException;
use Jose\Component\Core\Exception\LogicException;
use Jose\Component\Core\JWK;
use Jose\Component\Core\Util\Base64UrlSafe;
use Jose\Component\Encryption\Algorithm\KeyEncryption\KeyEncryption;
use Jose\Component\Encryption\Algorithm\KeyEncryption\WrappedKey;
use Override;
use function in_array;
use function is_string;
use function strlen;
use const OPENSSL_RAW_DATA;

final readonly class Chacha20Poly1305 implements KeyEncryption
{
    public function __construct()
    {
        if (! in_array('chacha20-poly1305', openssl_get_cipher_methods(), true)) {
            throw new LogicException('The algorithm "chacha20-poly1305" is not supported in this platform.');
        }
    }

    #[Override]
    public function allowedKeyTypes(): array
    {
        return ['oct'];
    }

    #[Override]
    public function name(): string
    {
        return 'chacha20-poly1305';
    }

    /**
     * @param array<string, mixed> $completeHeader
     */
    #[Override]
    public function encryptKey(JWK $key, string $cek, array $completeHeader): WrappedKey
    {
        $k = $this->getKey($key);
        $nonce = random_bytes(12);

        $tag = null;
        $result = openssl_encrypt($cek, 'chacha20-poly1305', $k, OPENSSL_RAW_DATA, $nonce, $tag);
        if ($result === false || ! is_string($tag) || strlen($tag) !== 16) {
            throw new EncryptionFailedException('Unable to encrypt the CEK');
        }

        return new WrappedKey($result, [
            'nonce' => Base64UrlSafe::encodeUnpadded($nonce),
            'tag' => Base64UrlSafe::encodeUnpadded($tag),
        ]);
    }

    /**
     * @param array<string, mixed> $header
     */
    #[Override]
    public function decryptKey(JWK $key, string $encrypted_cek, array $header, int $encryptionKeyLength): string
    {
        $k = $this->getKey($key);
        isset($header['nonce']) || throw new InvalidHeaderParameterException('The header parameter "nonce" is missing.');
        is_string($header['nonce']) || throw new InvalidHeaderParameterException('The header parameter "nonce" is not valid.');
        $nonce = Base64UrlSafe::decodeNoPadding($header['nonce']);
        if (strlen($nonce) !== 12) {
            throw new InvalidHeaderParameterException('The header parameter "nonce" is not valid.');
        }
        isset($header['tag']) || throw new InvalidHeaderParameterException('The header parameter "tag" is missing.');
        is_string($header['tag']) || throw new InvalidHeaderParameterException('The header parameter "tag" is not valid.');
        $tag = Base64UrlSafe::decodeNoPadding($header['tag']);
        if (strlen($tag) !== 16) {
            throw new InvalidHeaderParameterException('The header parameter "tag" is not valid.');
        }

        $result = openssl_decrypt($encrypted_cek, 'chacha20-poly1305', $k, OPENSSL_RAW_DATA, $nonce, $tag);
        if ($result === false) {
            throw new DecryptionFailedException('Unable to decrypt the CEK');
        }

        return $result;
    }

    #[Override]
    public function getKeyManagementMode(): string
    {
        return self::MODE_ENCRYPT;
    }

    private function getKey(JWK $key): string
    {
        if (! in_array($key->get('kty'), $this->allowedKeyTypes(), true)) {
            throw new InvalidKeyException('Wrong key type.');
        }
        if (! $key->has('k')) {
            throw new InvalidKeyException('The key parameter "k" is missing.');
        }
        $k = $key->get('k');
        if (! is_string($k)) {
            throw new InvalidKeyException('The key parameter "k" is invalid.');
        }
        $k = Base64UrlSafe::decodeNoPadding($k);
        if (strlen($k) !== 32) {
            throw new InvalidKeyException('Invalid key length.');
        }

        return $k;
    }
}
