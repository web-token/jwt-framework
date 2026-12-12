<?php

declare(strict_types=1);

namespace Jose\Experimental\KeyManagement;

use InvalidArgumentException;
use Jose\Component\Core\Exception\InvalidKeyException;
use Jose\Component\Core\Exception\MissingDependencyException;
use Jose\Component\Core\Exception\UnsupportedAlgorithmException;
use Jose\Component\Core\JWK;
use Jose\Component\Core\Util\Base64UrlSafe;
use ParagonIE\PQCrypto\Compat;
use RangeException;
use SensitiveParameter;
use function array_merge;
use function is_string;
use function method_exists;
use function sprintf;
use function strlen;
use const PHP_INT_SIZE;

/**
 * Experimental AKP keys for draft-ietf-cose-sphincs-plus-11.
 * Unlike ML-DSA, priv is the full 64-byte private key, not a seed.
 */
final readonly class SLHDSAKey
{
    public const HASHES = [
        'SLH-DSA-SHA2-128s' => 'sha2-128',
        'SLH-DSA-SHAKE-128s' => 'shake128',
    ];

    public const PUBLIC_KEY_LENGTH = 32;

    public const PRIVATE_KEY_LENGTH = 64;

    public const SIGNATURE_LENGTH = 7856;

    public static function isSupported(): bool
    {
        return PHP_INT_SIZE === 8 && self::supportsBackend(Compat::class);
    }

    public static function assertSupported(): void
    {
        if (! self::isSupported()) {
            throw new MissingDependencyException(
                'SLH-DSA requires 64-bit PHP and paragonie/pqcrypto_compat with SLH-DSA support.'
            );
        }
    }

    /**
     * @param array<string, mixed> $values Additional JWK metadata; key material cannot be overridden.
     */
    public static function generate(string $algorithm, array $values = []): JWK
    {
        self::assertAlgorithm($algorithm);
        self::assertSupported();
        $keys = Compat::slhdsa_keygen(self::HASHES[$algorithm], 'small');

        return self::fromPrivateKey($algorithm, $keys['signingKey']->bytes(), $values);
    }

    /**
     * Imports the FIPS 205 private key, which includes its public key in its final 32 bytes.
     *
     * @param array<string, mixed> $values Additional JWK metadata; key material cannot be overridden.
     */
    public static function fromPrivateKey(
        string $algorithm,
        #[SensitiveParameter]
        string $privateKey,
        array $values = []
    ): JWK {
        self::assertAlgorithm($algorithm);
        if (strlen($privateKey) !== self::PRIVATE_KEY_LENGTH) {
            throw new InvalidKeyException('The SLH-DSA private key must be 64 bytes long.');
        }

        return new JWK(array_merge($values, [
            'kty' => 'AKP',
            'alg' => $algorithm,
            'pub' => Base64UrlSafe::encodeUnpadded(substr($privateKey, -self::PUBLIC_KEY_LENGTH)),
            'priv' => Base64UrlSafe::encodeUnpadded($privateKey),
        ]));
    }

    public static function checkKey(JWK $key, string $algorithm): void
    {
        self::assertAlgorithm($algorithm);
        if ($key->find('kty') !== 'AKP' || $key->find('alg') !== $algorithm) {
            throw new InvalidKeyException(sprintf('An AKP key with alg "%s" is required.', $algorithm));
        }
        $publicKey = self::parameter($key, 'pub', self::PUBLIC_KEY_LENGTH);
        if (! $key->has('priv')) {
            return;
        }
        $privateKey = self::parameter($key, 'priv', self::PRIVATE_KEY_LENGTH);
        if (! hash_equals(substr($privateKey, -self::PUBLIC_KEY_LENGTH), $publicKey)) {
            throw new InvalidKeyException('The SLH-DSA public key does not match the public key in the private key.');
        }
    }

    private static function supportsBackend(string $class): bool
    {
        return method_exists($class, 'slhdsa_keygen')
            && method_exists($class, 'slhdsa_sign')
            && method_exists($class, 'slhdsa_verify');
    }

    private static function parameter(JWK $key, string $name, int $length): string
    {
        $value = $key->find($name);
        if (! is_string($value)) {
            throw new InvalidKeyException(sprintf('The SLH-DSA "%s" parameter must be a base64url string.', $name));
        }
        try {
            $value = Base64UrlSafe::decodeNoPadding($value);
        } catch (InvalidArgumentException|RangeException $e) {
            throw new InvalidKeyException(sprintf('Invalid base64url in the SLH-DSA "%s" parameter.', $name), 0, $e);
        }
        if (strlen($value) !== $length) {
            throw new InvalidKeyException(sprintf('The SLH-DSA "%s" parameter must decode to %d bytes.', $name, $length));
        }

        return $value;
    }

    private static function assertAlgorithm(string $algorithm): void
    {
        if (! isset(self::HASHES[$algorithm])) {
            throw new UnsupportedAlgorithmException(sprintf('Unsupported SLH-DSA algorithm "%s".', $algorithm));
        }
    }
}
