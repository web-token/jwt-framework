<?php

declare(strict_types=1);

namespace Jose\Experimental\KeyEncryption;

use Jose\Component\Core\Exception\DecryptionFailedException;
use Jose\Component\Core\Exception\EncryptionFailedException;
use Jose\Component\Core\Exception\InvalidHeaderParameterException;
use Jose\Component\Core\Exception\InvalidKeyException;
use Jose\Component\Core\JWK;
use Jose\Component\Core\Util\Base64UrlSafe;
use Jose\Component\Encryption\Algorithm\KeyEncryption\KeyEncryption;
use Jose\Component\Encryption\Algorithm\KeyEncryption\WrappedKey;
use Override;
use function in_array;
use function is_string;
use function strlen;
use const OPENSSL_RAW_DATA;

abstract readonly class AESCTR implements KeyEncryption
{
    #[Override]
    public function allowedKeyTypes(): array
    {
        return ['oct'];
    }

    /**
     * @param array<string, mixed> $completeHeader
     */
    #[Override]
    public function encryptKey(JWK $key, string $cek, array $completeHeader): WrappedKey
    {
        $k = $this->getKey($key);
        $iv = random_bytes(16);

        $result = openssl_encrypt($cek, $this->getMode(), $k, OPENSSL_RAW_DATA, $iv);
        if ($result === false) {
            throw new EncryptionFailedException('Unable to encrypt the CEK');
        }

        return new WrappedKey($result, [
            'iv' => Base64UrlSafe::encodeUnpadded($iv),
        ]);
    }

    /**
     * @param array<string, mixed> $header
     */
    #[Override]
    public function decryptKey(JWK $key, string $encrypted_cek, array $header, int $encryptionKeyLength): string
    {
        $k = $this->getKey($key);
        isset($header['iv']) || throw new InvalidHeaderParameterException('The header parameter "iv" is missing.');
        is_string($header['iv']) || throw new InvalidHeaderParameterException('The header parameter "iv" is not valid.');
        $iv = Base64UrlSafe::decodeNoPadding($header['iv']);

        $result = openssl_decrypt($encrypted_cek, $this->getMode(), $k, OPENSSL_RAW_DATA, $iv);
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

    abstract protected function getMode(): string;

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
        $keySize = $this->getKeySize();
        if ($keySize !== null && strlen($k) * 8 !== $keySize) {
            throw new InvalidKeyException('Invalid key length.');
        }

        return $k;
    }

    private function getKeySize(): ?int
    {
        return match ($this->getMode()) {
            'aes-128-ctr' => 128,
            'aes-192-ctr' => 192,
            'aes-256-ctr' => 256,
            default => null,
        };
    }
}
