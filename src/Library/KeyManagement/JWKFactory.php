<?php

declare(strict_types=1);

namespace Jose\Component\KeyManagement;

use Jose\Component\Core\Exception\InvalidKeyException;
use Jose\Component\Core\Exception\MissingDependencyException;
use Jose\Component\Core\Exception\RuntimeException;
use Jose\Component\Core\JWK;
use Jose\Component\Core\JWKSet;
use Jose\Component\Core\Util\AKPKey;
use Jose\Component\Core\Util\Base64UrlSafe;
use Jose\Component\Core\Util\BoundedJsonDecoder;
use Jose\Component\Core\Util\ECKey;
use Jose\Component\Core\Util\OKPKey;
use Jose\Component\KeyManagement\KeyConverter\KeyConverter;
use Jose\Component\KeyManagement\KeyConverter\RSAKey;
use JsonException;
use OpenSSLCertificate;
use Override;
use SensitiveParameter;
use Throwable;
use function array_key_exists;
use function extension_loaded;
use function is_array;
use function is_string;
use function trigger_deprecation;
use const JSON_THROW_ON_ERROR;
use const OPENSSL_KEYTYPE_RSA;

/**
 * The default implementation of the key factory.
 *
 * Several of its methods reach for OpenSSL, for sodium or for the filesystem. It is registered in the bundle, it can be
 * injected through JWKFactoryInterface and it can be decorated.
 *
 * @see \Jose\Tests\Component\KeyManagement\JWKFactoryTest
 */
final readonly class JWKFactory implements JWKFactoryInterface
{
    #[Override]
    public function rsa(int $size, array $values = []): JWK
    {
        if (! extension_loaded('openssl')) {
            throw new MissingDependencyException('Please install the OpenSSL extension');
        }
        if ($size % 8 !== 0) {
            throw new InvalidKeyException('Invalid key size.');
        }
        if ($size < 512) {
            throw new InvalidKeyException('Key length is too short. It needs to be at least 512 bits.');
        }

        $key = openssl_pkey_new([
            'private_key_bits' => $size,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        if ($key === false) {
            throw new InvalidKeyException('Unable to create the key');
        }
        $details = openssl_pkey_get_details($key);
        if (! is_array($details)) {
            throw new InvalidKeyException('Unable to create the key');
        }
        $rsa = RSAKey::createFromKeyDetails($details['rsa']);
        $values = array_merge($values, $rsa->toArray());

        return new JWK($values);
    }

    #[Override]
    public function ec(string $curve, array $values = []): JWK
    {
        return ECKey::createECKey($curve, $values);
    }

    #[Override]
    public function oct(int $size, array $values = []): JWK
    {
        if ($size < 8 || $size % 8 !== 0) {
            throw new InvalidKeyException('Invalid key size.');
        }

        return $this->fromSecret(random_bytes(max(1, intdiv($size, 8))), $values);
    }

    #[Override]
    public function okp(string $curve, array $values = []): JWK
    {
        $key = OKPKey::generate($curve);

        return new JWK([
            ...$values,
            'kty' => 'OKP',
            'crv' => $curve,
            'd' => $key->get('d'),
            'x' => $key->get('x'),
        ]);
    }

    #[Override]
    public function mldsa(string $algorithm, array $values = []): JWK
    {
        $seed = null;
        if (array_key_exists('priv', $values)) {
            if (! is_string($values['priv'])) {
                throw new InvalidKeyException('Invalid AKP key. The "priv" parameter must be the base64url encoded seed.');
            }
            $seed = Base64UrlSafe::decodeNoPadding($values['priv']);
        }
        $key = AKPKey::generate($algorithm, $seed);

        return new JWK([
            ...$values,
            ...$key->all(),
        ]);
    }

    #[Override]
    public function none(array $values = []): JWK
    {
        $values = [
            ...$values,
            'kty' => 'none',
            'alg' => 'none',
            'use' => 'sig',
        ];

        return new JWK($values);
    }

    /**
     * The JsonException of json_decode() is thrown again as a copy: the arguments recorded in its trace include the
     * document, and the key with it.
     */
    #[Override]
    public function fromJsonObject(#[SensitiveParameter] string $value, bool $unbounded = false): JWK|JWKSet
    {
        BoundedJsonDecoder::checkDocument($value, $unbounded, __METHOD__);
        try {
            $json = json_decode($value, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            throw new JsonException($exception->getMessage(), $exception->getCode());
        }
        if (! is_array($json)) {
            throw new InvalidKeyException('Invalid key or key set.');
        }
        /** @var array<string, mixed> $json */
        return $this->fromValues($json);
    }

    #[Override]
    public function fromValues(array $values): JWK|JWKSet
    {
        if (array_key_exists('keys', $values) && is_array($values['keys'])) {
            return JWKSet::createFromKeyData($values);
        }

        return new JWK($values);
    }

    #[Override]
    public function fromSecret(string $secret, array $additionalValues = []): JWK
    {
        $values = array_merge(
            $additionalValues,
            [
                'kty' => 'oct',
                'k' => Base64UrlSafe::encodeUnpadded($secret),
            ]
        );

        return new JWK($values);
    }

    #[Override]
    public function fromCertificateFile(string $file, array $additionalValues = []): JWK
    {
        $values = KeyConverter::loadKeyFromCertificateFile($file);
        $values = array_merge($values, $additionalValues);

        return new JWK($values);
    }

    #[Override]
    public function fromKeySet(JWKSet $jwkset, int|string $index): JWK
    {
        return $jwkset->get($index);
    }

    #[Override]
    public function fromPKCS12CertificateFile(string $file, string $secret = '', array $additionalValues = []): JWK
    {
        try {
            $content = file_get_contents($file);
            if (! is_string($content)) {
                throw new RuntimeException('Unable to read the file.');
            }
            openssl_pkcs12_read($content, $certs, $secret);
            if (! is_array($certs) || ! array_key_exists('pkey', $certs)) {
                throw new RuntimeException('Unable to load the certificates.');
            }
            /** @var array{pkey: string} $certs */
            return $this->fromKey($certs['pkey'], null, $additionalValues);
        } catch (Throwable $throwable) {
            throw new RuntimeException('Unable to load the certificates.', $throwable->getCode(), $throwable);
        }
    }

    /**
     * A string that starts with "file://" is read by OpenSSL as the path of a local file: it is deprecated since
     * 4.4.0 and refused in 5.0.0. Call fromCertificateFile() to load a file.
     */
    #[Override]
    public function fromCertificate(string $certificate, array $additionalValues = []): JWK
    {
        self::deprecateFileUrl($certificate, __FUNCTION__, 'fromCertificateFile');
        $values = KeyConverter::loadKeyFromCertificate($certificate);
        $values = array_merge($values, $additionalValues);

        return new JWK($values);
    }

    #[Override]
    public function fromX509Resource(OpenSSLCertificate $res, array $additionalValues = []): JWK
    {
        $values = KeyConverter::loadKeyFromX509Resource($res);
        $values = array_merge($values, $additionalValues);

        return new JWK($values);
    }

    #[Override]
    public function fromKeyFile(string $file, ?string $password = null, array $additionalValues = []): JWK
    {
        $values = KeyConverter::loadFromKeyFile($file, $password);
        $values = array_merge($values, $additionalValues);

        return new JWK($values);
    }

    /**
     * A string that starts with "file://" is read by OpenSSL as the path of a local file: it is deprecated since
     * 4.4.0 and refused in 5.0.0. Call fromKeyFile() to load a file.
     */
    #[Override]
    public function fromKey(string $key, ?string $password = null, array $additionalValues = []): JWK
    {
        self::deprecateFileUrl($key, __FUNCTION__, 'fromKeyFile');
        $values = KeyConverter::loadFromKey($key, $password);
        $values = array_merge($values, $additionalValues);

        return new JWK($values);
    }

    #[Override]
    public function fromX5C(array $x5c, array $additionalValues = []): JWK
    {
        $values = KeyConverter::loadFromX5C($x5c);
        $values = array_merge($values, $additionalValues);

        return new JWK($values);
    }

    /**
     * Raises the notice emitted when the content of a certificate or of a key starts with "file://", which OpenSSL
     * would open as a local file.
     */
    private static function deprecateFileUrl(#[SensitiveParameter] string $value, string $method, string $replacement): void
    {
        if (! str_starts_with($value, 'file://')) {
            return;
        }
        trigger_deprecation(
            'web-token/jwt-framework',
            '4.4.0',
            'Passing a string that starts with "file://" to "%s::%s()" is deprecated and will be refused in 5.0.0: OpenSSL reads it as the path of a local file. Call "%s()" to load a file.',
            self::class,
            $method,
            $replacement
        );
    }
}
