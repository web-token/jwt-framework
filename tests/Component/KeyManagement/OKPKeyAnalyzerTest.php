<?php

declare(strict_types=1);

namespace Jose\Tests\Component\KeyManagement;

use Jose\Component\Core\JWK;
use Jose\Component\Core\Util\Base64UrlSafe;
use Jose\Component\Core\Util\OKPKey;
use Jose\Component\KeyManagement\Analyzer\AlgorithmAnalyzer;
use Jose\Component\KeyManagement\Analyzer\KeyAnalyzer;
use Jose\Component\KeyManagement\Analyzer\MessageBag;
use Jose\Component\KeyManagement\Analyzer\OKPKeyAnalyzer;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function sprintf;
use function str_repeat;

/**
 * @internal
 */
final class OKPKeyAnalyzerTest extends TestCase
{
    /**
     * @return iterable<string, array{string, int}>
     */
    public static function curves(): iterable
    {
        yield 'Ed25519' => ['Ed25519', 32];
        yield 'Ed448' => ['Ed448', 57];
        yield 'X25519' => ['X25519', 32];
        yield 'X448' => ['X448', 56];
    }

    #[Test]
    #[DataProvider('curves')]
    public function aWellFormedKeyRaisesNoMessage(string $curve, int $size): void
    {
        $key = self::key($curve, $size, $size);

        static::assertSame([], self::analyze(new OKPKeyAnalyzer(), $key));
        static::assertSame([], self::analyze(new OKPKeyAnalyzer(), $key->toPublic()));
    }

    #[Test]
    public function otherKeyTypesAreIgnored(): void
    {
        $key = new JWK([
            'kty' => 'oct',
            'k' => 'AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow',
        ]);

        static::assertSame([], self::analyze(new OKPKeyAnalyzer(), $key));
    }

    #[Test]
    public function aMissingCurveIsReported(): void
    {
        $key = new JWK([
            'kty' => 'OKP',
            'x' => Base64UrlSafe::encodeUnpadded(random_bytes(32)),
        ]);

        static::assertSame(
            ['high: Invalid key. The component "crv" is missing.'],
            self::analyze(new OKPKeyAnalyzer(), $key)
        );
    }

    #[Test]
    public function anUnknownCurveIsReported(): void
    {
        $key = new JWK([
            'kty' => 'OKP',
            'crv' => 'Ed512',
            'x' => Base64UrlSafe::encodeUnpadded(random_bytes(32)),
        ]);

        static::assertSame(
            ['high: Invalid key. The curve "Ed512" is not supported.'],
            self::analyze(new OKPKeyAnalyzer(), $key)
        );
    }

    #[Test]
    #[DataProvider('curves')]
    public function componentsOfTheWrongSizeAreReported(string $curve, int $size): void
    {
        $key = self::key($curve, $size + 1, $size - 1);

        static::assertSame([
            sprintf('high: Invalid key. The component "x" size shall be %d bytes.', $size),
            sprintf('high: Invalid key. The component "d" size shall be %d bytes.', $size),
        ], self::analyze(new OKPKeyAnalyzer(), $key));
    }

    #[Test]
    public function aNonStringComponentIsReported(): void
    {
        $key = new JWK([
            'kty' => 'OKP',
            'crv' => 'Ed25519',
            'x' => 42,
        ]);

        static::assertSame(
            ['high: Invalid key. The component "x" shall be a string.'],
            self::analyze(new OKPKeyAnalyzer(), $key)
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function ed25519PointsOfSmallOrder(): iterable
    {
        yield 'neutral point, order 1' => ["\x01" . str_repeat("\0", 31)];
        yield 'y = 0, order 4' => [str_repeat("\0", 32)];
        yield 'y = -1, order 2' => ["\xec" . str_repeat("\xff", 30) . "\x7f"];
    }

    #[Test]
    #[DataProvider('ed25519PointsOfSmallOrder')]
    public function anEd25519KeyOfSmallOrderIsReported(string $x): void
    {
        $key = new JWK([
            'kty' => 'OKP',
            'crv' => 'Ed25519',
            'x' => Base64UrlSafe::encodeUnpadded($x),
        ]);

        static::assertSame(
            ['high: Invalid key. The point of the Ed25519 public key is of small order.'],
            self::analyze(new OKPKeyAnalyzer(), $key)
        );
    }

    #[Test]
    public function anEd25519KeyThatIsNoPointIsReported(): void
    {
        $key = new JWK([
            'kty' => 'OKP',
            'crv' => 'Ed25519',
            'x' => Base64UrlSafe::encodeUnpadded("\x02" . str_repeat("\0", 31)),
        ]);

        static::assertSame(
            ['high: Invalid key. The point is not a valid Ed25519 public key.'],
            self::analyze(new OKPKeyAnalyzer(), $key)
        );
    }

    #[Test]
    public function anEd25519KeyOutsideThePrimeOrderSubgroupIsReportedWithSodiumOnly(): void
    {
        $key = new JWK([
            'kty' => 'OKP',
            'crv' => 'Ed25519',
            'x' => Base64UrlSafe::encodeUnpadded(
                hex2bin('9c94cb2663e2140be35aafbbcc90981dc72785ea5e9046d19a3e770c3b8fba79')
            ),
        ]);
        $expected = OKPKey::supportsSodium(OKPKey::CURVE_ED25519)
            ? ['high: Invalid key. The point is not a valid Ed25519 public key.']
            : [];

        static::assertSame($expected, self::analyze(new OKPKeyAnalyzer(), $key));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function ed448PointsOfSmallOrder(): iterable
    {
        yield 'neutral point, order 1' => ["\x01" . str_repeat("\0", 56)];
        yield 'x = 1, y = 0, order 4' => [str_repeat("\0", 56) . "\x80"];
    }

    #[Test]
    #[DataProvider('ed448PointsOfSmallOrder')]
    public function anEd448KeyOfSmallOrderIsReported(string $x): void
    {
        $key = new JWK([
            'kty' => 'OKP',
            'crv' => 'Ed448',
            'x' => Base64UrlSafe::encodeUnpadded($x),
        ]);

        static::assertSame(
            ['high: Invalid key. The point of the Ed448 public key is of small order.'],
            self::analyze(new OKPKeyAnalyzer(), $key)
        );
    }

    /**
     * @return iterable<string, array{string, string, list<string>}>
     */
    public static function algorithmsAndCurves(): iterable
    {
        yield 'Ed25519 with Ed25519' => ['Ed25519', 'Ed25519', []];
        yield 'Ed25519 with EdDSA' => ['Ed25519', 'EdDSA', []];
        yield 'Ed448 with Ed448' => ['Ed448', 'Ed448', []];
        yield 'X25519 with ECDH-ES' => ['X25519', 'ECDH-ES', []];
        yield 'X448 with ECDH-ES+A256KW' => ['X448', 'ECDH-ES+A256KW', []];
        yield 'Ed448 with EdDSA' => [
            'Ed448',
            'EdDSA',
            ['high: Invalid key. The algorithm "EdDSA" cannot be used with the curve "Ed448"; use "Ed448".'],
        ];
        yield 'Ed448 with Ed25519' => [
            'Ed448',
            'Ed25519',
            ['high: Invalid key. The algorithm "Ed25519" cannot be used with the curve "Ed448"; use "Ed448".'],
        ];
        yield 'Ed25519 with Ed448' => [
            'Ed25519',
            'Ed448',
            ['high: Invalid key. The algorithm "Ed448" cannot be used with the curve "Ed25519"; use "Ed25519".'],
        ];
        yield 'Ed25519 with ECDH-ES' => [
            'Ed25519',
            'ECDH-ES',
            ['high: Invalid key. The algorithm "ECDH-ES" cannot be used with the curve "Ed25519".'],
        ];
        yield 'X448 with Ed448' => [
            'X448',
            'Ed448',
            ['high: Invalid key. The algorithm "Ed448" cannot be used with the curve "X448".'],
        ];
        yield 'X25519 with EdDSA' => [
            'X25519',
            'EdDSA',
            ['high: Invalid key. The algorithm "EdDSA" cannot be used with the curve "X25519".'],
        ];
    }

    #[Test]
    #[DataProvider('algorithmsAndCurves')]
    public function theAlgorithmMustMatchTheCurve(string $curve, string $algorithm, array $expected): void
    {
        $key = new JWK(self::key($curve, OKPKey::KEY_SIZES[$curve], OKPKey::KEY_SIZES[$curve])->all() + [
            'alg' => $algorithm,
        ]);

        static::assertSame($expected, self::analyze(new OKPKeyAnalyzer(), $key));
    }

    #[Test]
    public function theDeprecatedEdDSAAlgorithmIsReportedWithItsReplacement(): void
    {
        $ed25519 = new JWK(self::key('Ed25519', 32, 32)->all() + [
            'alg' => 'EdDSA',
        ]);
        $ed448 = new JWK(self::key('Ed448', 57, 57)->all() + [
            'alg' => 'EdDSA',
        ]);

        static::assertSame(
            ['medium: The algorithm "EdDSA" is deprecated. Use the fully-specified "Ed25519" algorithm instead.'],
            self::analyze(new AlgorithmAnalyzer(), $ed25519)
        );
        static::assertSame(
            ['medium: The algorithm "EdDSA" is deprecated. Use the fully-specified "Ed448" algorithm instead.'],
            self::analyze(new AlgorithmAnalyzer(), $ed448)
        );
        static::assertSame([], self::analyze(new AlgorithmAnalyzer(), new JWK(self::key('Ed25519', 32, 32)->all() + [
            'alg' => 'Ed25519',
        ])));
        static::assertSame(
            ['medium: The parameter "alg" should be added.'],
            self::analyze(new AlgorithmAnalyzer(), self::key('Ed25519', 32, 32))
        );
    }

    /**
     * @return list<string>
     */
    private static function analyze(KeyAnalyzer $analyzer, JWK $key): array
    {
        $bag = new MessageBag();
        $analyzer->analyze($key, $bag);
        $messages = [];
        foreach ($bag as $message) {
            $messages[] = sprintf('%s: %s', $message->getSeverity(), $message->getMessage());
        }

        return $messages;
    }

    /**
     * A well-formed Ed25519 key takes the "x" of RFC 8037 appendix A.1: random bytes are a point only half of the time.
     */
    private static function key(string $curve, int $xSize, int $dSize): JWK
    {
        $x = Base64UrlSafe::encodeUnpadded(random_bytes($xSize));
        if ($curve === OKPKey::CURVE_ED25519 && $xSize === OKPKey::KEY_SIZES[$curve]) {
            $x = '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo';
        }

        return new JWK([
            'kty' => 'OKP',
            'crv' => $curve,
            'x' => $x,
            'd' => Base64UrlSafe::encodeUnpadded(random_bytes($dSize)),
        ]);
    }
}
