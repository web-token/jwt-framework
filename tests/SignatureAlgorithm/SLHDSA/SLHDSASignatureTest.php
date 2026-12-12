<?php

declare(strict_types=1);

namespace Jose\Tests\SignatureAlgorithm\SLHDSA;

use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\Exception\InvalidKeyException;
use Jose\Component\Core\JWK;
use Jose\Component\Core\Util\Base64UrlSafe;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\JWSVerifier;
use Jose\Component\Signature\Serializer\CompactSerializer;
use Jose\Component\Signature\Serializer\JSONFlattenedSerializer;
use Jose\Component\Signature\Serializer\JSONGeneralSerializer;
use Jose\Experimental\KeyManagement\SLHDSAKey;
use Jose\Experimental\Signature\SLHDSA;
use Jose\Experimental\Signature\SLHDSASHA2128s;
use Jose\Experimental\Signature\SLHDSASHAKE128s;
use ParagonIE\PQCrypto\Compat;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use function chr;
use function ord;
use function strlen;
use const JSON_THROW_ON_ERROR;
use const PHP_VERSION_ID;

/**
 * @internal
 *
 * @phpstan-type Example array{key: array<string, string>, message: string, signature: string}
 */
final class SLHDSASignatureTest extends TestCase
{
    /**
     * @return iterable<string, array{Example}>
     */
    public static function examples(): iterable
    {
        $examples = json_decode(file_get_contents(__DIR__ . '/../../fixtures/slhdsa/openssl.json'), true, 512, JSON_THROW_ON_ERROR);
        foreach ($examples as $example) {
            yield $example['key']['alg'] => [$example];
        }
    }

    /**
     * @param Example $example
     */
    #[Test]
    #[DataProvider('examples')]
    public function anOpenSslPureSignatureVerifies(array $example): void
    {
        $algorithm = self::algorithm($example['key']['alg']);
        $key = new JWK($example['key']);
        $message = hex2bin($example['message']);
        $signature = hex2bin($example['signature']);

        static::assertSame(['AKP'], $algorithm->allowedKeyTypes());
        static::assertTrue($algorithm->verify($key->toPublic(), $message, $signature));
        static::assertFalse($algorithm->verify($key, $message . 'changed', $signature));
        $signature[100] = chr(ord($signature[100]) ^ 1);
        static::assertFalse($algorithm->verify($key, $message, $signature));
        static::assertFalse($algorithm->verify($key, $message, substr($signature, 1)));
        static::assertFalse($algorithm->verify($key, $message, $signature . 'x'));
        static::assertFalse($algorithm->verify($key, $message, ''));
    }

    /**
     * @param Example $example
     */
    #[Test]
    #[DataProvider('examples')]
    public function aJwsRoundTripsThroughEverySerializer(array $example): void
    {
        $algorithm = self::algorithm($example['key']['alg']);
        $key = new JWK($example['key']);
        $manager = new AlgorithmManager([$algorithm]);
        $payload = "message\x00";
        $verifier = new JWSVerifier($manager);
        $jws = (new JWSBuilder($manager))
            ->withPayload($payload)
            ->addSignature($key, [
                'alg' => $algorithm->name(),
            ])
            ->build();
        foreach ([new CompactSerializer(), new JSONFlattenedSerializer(), new JSONGeneralSerializer()] as $serializer) {
            $loaded = $serializer->unserialize($serializer->serialize($jws, 0));
            static::assertTrue($verifier->verify($loaded, $key->toPublic(), 0)->isVerified());
            static::assertSame($payload, $loaded->getPayload());
        }
        $jwsSignature = $jws->getSignature(0);
        $signature = $jwsSignature->getSignature();
        static::assertSame(SLHDSAKey::SIGNATURE_LENGTH, strlen($signature));
        $signingInput = $jwsSignature->getEncodedProtectedHeader() . '.' . Base64UrlSafe::encodeUnpadded($payload);
        $publicKey = Base64UrlSafe::decodeNoPadding($key->getString('pub'));
        $hash = SLHDSAKey::HASHES[$algorithm->name()];

        // If native SLH-DSA is available, independently check a locally produced signature.
        $oid = $algorithm->name() === 'SLH-DSA-SHA2-128s' ? '14' : '1a';
        $publicDer = hex2bin('3030300b06096086480165030403' . $oid . '032100') . $publicKey;
        $publicPem = PEM::create(PEM::TYPE_PUBLIC_KEY, $publicDer)->string();
        $nativeKey = PHP_VERSION_ID >= 80400 ? @openssl_pkey_get_public($publicPem) : false;
        while (openssl_error_string() !== false) {
        }
        if ($nativeKey !== false) {
            static::assertSame(1, openssl_verify($signingInput, $signature, $nativeKey, 0));
        }
        static::assertTrue(Compat::slhdsa_verify($publicKey, $signature, $signingInput, $hash, 'small', ''));
        static::assertFalse(Compat::slhdsa_verify($publicKey, $signature, $signingInput, $hash, 'small', "\x00"));
    }

    /**
     * @param Example $example
     */
    #[Test]
    #[DataProvider('examples')]
    public function aPublicKeyCannotSign(array $example): void
    {
        $algorithm = self::algorithm($example['key']['alg']);
        $this->expectException(InvalidKeyException::class);
        $algorithm->sign((new JWK($example['key']))->toPublic(), 'message');
    }

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function malformedKeys(): iterable
    {
        $key = [
            'kty' => 'AKP',
            'alg' => 'SLH-DSA-SHA2-128s',
            'pub' => Base64UrlSafe::encodeUnpadded(str_repeat('p', 32)),
            'priv' => Base64UrlSafe::encodeUnpadded(str_repeat('p', 64)),
        ];
        foreach ([
            'kty' => ['OKP'],
            'alg' => ['SLH-DSA-SHAKE-128s', 'ML-DSA-44', null],
            'pub' => [null, [], '!', 'AA==', '', Base64UrlSafe::encodeUnpadded(str_repeat('p', 31))],
            'priv' => [
                [],
                '!',
                Base64UrlSafe::encodeUnpadded(str_repeat('p', 32)),
                Base64UrlSafe::encodeUnpadded(str_repeat('s', 64)),
            ],
        ] as $parameter => $invalidValues) {
            foreach ($invalidValues as $index => $value) {
                yield "invalid {$parameter} #{$index}" => [[
                    $parameter => $value,
                ] + $key];
            }
        }
        foreach (['alg', 'pub'] as $parameter) {
            $incomplete = $key;
            unset($incomplete[$parameter]);
            yield "missing {$parameter}" => [$incomplete];
        }
    }

    /**
     * @param array<string, mixed> $values
     */
    #[Test]
    #[DataProvider('malformedKeys')]
    public function invalidKeysAreRejectedBeforeSigning(array $values): void
    {
        $algorithm = self::algorithm('SLH-DSA-SHA2-128s');
        $this->expectException(InvalidKeyException::class);
        $algorithm->sign(new JWK($values), 'message');
    }

    /**
     * @param array<string, mixed> $values
     */
    #[Test]
    #[DataProvider('malformedKeys')]
    public function invalidKeysAreRejectedBeforeVerification(array $values): void
    {
        $algorithm = self::algorithm('SLH-DSA-SHA2-128s');
        $this->expectException(InvalidKeyException::class);
        $algorithm->verify(new JWK($values), 'message', str_repeat('x', SLHDSAKey::SIGNATURE_LENGTH));
    }

    private static function algorithm(string $name): SLHDSA
    {
        if (! SLHDSA::isSupported()) {
            static::markTestSkipped('Install paragonie/pqcrypto_compat with SLH-DSA support.');
        }

        return $name === 'SLH-DSA-SHA2-128s' ? new SLHDSASHA2128s() : new SLHDSASHAKE128s();
    }
}
