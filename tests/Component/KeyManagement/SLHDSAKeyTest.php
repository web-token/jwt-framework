<?php

declare(strict_types=1);

namespace Jose\Tests\Component\KeyManagement;

use Jose\Component\Core\Exception\InvalidKeyException;
use Jose\Component\Core\Exception\UnsupportedAlgorithmException;
use Jose\Component\Core\JWK;
use Jose\Component\Core\Util\Base64UrlSafe;
use Jose\Component\KeyManagement\Analyzer\MessageBag;
use Jose\Component\KeyManagement\Analyzer\MLDSAKeyAnalyzer;
use Jose\Experimental\KeyManagement\SLHDSAKey;
use Jose\Experimental\KeyManagement\SLHDSAKeyAnalyzer;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function strlen;
use const JSON_UNESCAPED_SLASHES;

/**
 * @internal
 */
final class SLHDSAKeyTest extends TestCase
{
    /**
     * @return iterable<array{string}>
     */
    public static function algorithms(): iterable
    {
        yield ['SLH-DSA-SHA2-128s'];
        yield ['SLH-DSA-SHAKE-128s'];
    }

    #[Test]
    #[DataProvider('algorithms')]
    public function privateKeyImportPreservesTheDraftRepresentation(string $algorithm): void
    {
        $privateKey = str_repeat('s', 32) . str_repeat('p', 32);
        $key = SLHDSAKey::fromPrivateKey($algorithm, $privateKey, [
            'kid' => 'key-1',
            'alg' => 'wrong',
            'pub' => 'wrong',
        ]);
        SLHDSAKey::checkKey($key, $algorithm);
        static::assertSame($algorithm, $key->get('alg'));
        static::assertSame('key-1', $key->get('kid'));
        static::assertSame($privateKey, Base64UrlSafe::decodeNoPadding($key->get('priv')));
        static::assertSame(str_repeat('p', 32), Base64UrlSafe::decodeNoPadding($key->get('pub')));
        static::assertFalse($key->toPublic()->has('priv'));
        $canonical = json_encode([
            'alg' => $algorithm,
            'kty' => 'AKP',
            'pub' => $key->get('pub'),
        ], JSON_UNESCAPED_SLASHES);
        static::assertSame(Base64UrlSafe::encodeUnpadded(hash('sha256', $canonical, true)), $key->thumbprint('sha256'));
        static::assertSame($key->thumbprint('sha256'), $key->toPublic()->thumbprint('sha256'));
        static::assertSame($key->all(), JWK::createFromJson(json_encode($key))->all());
        $bag = new MessageBag();
        (new MLDSAKeyAnalyzer())->analyze($key, $bag);
        (new SLHDSAKeyAnalyzer())->analyze($key, $bag);
        static::assertSame([], $bag->all());
    }

    #[Test]
    #[DataProvider('algorithms')]
    public function generatedKeysHaveTheExpectedPublicAndPrivateParts(string $algorithm): void
    {
        if (! SLHDSAKey::isSupported()) {
            static::markTestSkipped('Install paragonie/pqcrypto_compat with SLH-DSA support.');
        }
        $key = SLHDSAKey::generate($algorithm, [
            'kid' => 'generated',
        ]);
        SLHDSAKey::checkKey($key, $algorithm);
        static::assertSame('generated', $key->get('kid'));
        static::assertSame(64, strlen(Base64UrlSafe::decodeNoPadding($key->get('priv'))));
        static::assertSame(32, strlen(Base64UrlSafe::decodeNoPadding($key->get('pub'))));
    }

    #[Test]
    public function theMlDsaSeedRepresentationCannotBeImported(): void
    {
        $this->expectException(InvalidKeyException::class);
        SLHDSAKey::fromPrivateKey('SLH-DSA-SHA2-128s', str_repeat('s', 32));
    }

    #[Test]
    public function unregisteredParameterSetsAreRefused(): void
    {
        $this->expectException(UnsupportedAlgorithmException::class);
        SLHDSAKey::generate('SLH-DSA-SHA2-128f');
    }

    #[Test]
    public function theAnalyzerReportsMalformedKeysWithoutABackend(): void
    {
        $bag = new MessageBag();
        (new SLHDSAKeyAnalyzer())->analyze(new JWK([
            'kty' => 'AKP',
            'alg' => 'SLH-DSA-SHA2-128s',
            'pub' => '!',
        ]), $bag);
        static::assertCount(1, $bag->all());
        static::assertStringContainsString('Invalid base64url', $bag->all()[0]->getMessage());
    }
}
