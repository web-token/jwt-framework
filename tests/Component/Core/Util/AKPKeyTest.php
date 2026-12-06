<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Core\Util;

use Jose\Component\Core\Exception\InvalidKeyException;
use Jose\Component\Core\Exception\UnsupportedAlgorithmException;
use Jose\Component\Core\JWK;
use Jose\Component\Core\Util\AKPKey;
use Jose\Component\Core\Util\Base64UrlSafe;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Integer;
use SpomkyLabs\Pki\ASN1\Type\Primitive\ObjectIdentifier;
use SpomkyLabs\Pki\ASN1\Type\Primitive\OctetString;
use function chr;
use function is_resource;
use function sprintf;
use function strlen;
use const E_USER_DEPRECATED;
use const JSON_THROW_ON_ERROR;
use const PHP_BINARY;
use const PHP_VERSION_ID;

/**
 * The OpenSSL plumbing of the AKP keys: the PEM forms of RFC 9881, key generation and PEM loading.
 *
 * @internal
 */
final class AKPKeyTest extends TestCase
{
    private const RFC9881 = __DIR__ . '/../../../fixtures/rfc9881';

    #[Test]
    public function theGateNeedsPhp84AndAnOpenSSLRuntimeProvidingMLDSA(): void
    {
        static::assertSame(PHP_VERSION_ID >= 80400 && AKPKey::isProvidedByOpenSSL(), AKPKey::supportsOpenSSL());
        static::assertSame(AKPKey::isProvidedByOpenSSL(), AKPKey::isProvidedByOpenSSL());
        if (PHP_VERSION_ID < 80400) {
            static::assertStringContainsString('PHP 8.4', AKPKey::missingDependency());
        }
    }

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function openSSLVectors(): iterable
    {
        $vectors = json_decode(
            (string) file_get_contents(__DIR__ . '/../../../fixtures/rfc9964/openssl-cli/vectors.json'),
            true,
            512,
            JSON_THROW_ON_ERROR
        );
        foreach ($vectors as $vector) {
            yield $vector['algorithm'] => [$vector];
        }
    }

    /**
     * A public key PEM is loaded without OpenSSL: the SubjectPublicKeyInfo is read as such.
     *
     * @param array<string, mixed> $vector
     */
    #[Test]
    #[DataProvider('openSSLVectors')]
    public function aPublicKeyPemIsLoadedOnEveryPlatform(array $vector): void
    {
        static::assertTrue(AKPKey::isMLDSAPEM($vector['public_key_pem']));

        $values = AKPKey::loadFromPEM($vector['public_key_pem']);

        static::assertSame([
            'kty' => 'AKP',
            'alg' => $vector['algorithm'],
            'pub' => Base64UrlSafe::encodeUnpadded(hex2bin($vector['pub_hex'])),
        ], $values);
        static::assertSame(trim($vector['public_key_pem']), trim(AKPKey::convertPublicKeyToPEM(new JWK($values))));
    }

    /**
     * @param array<string, mixed> $vector
     */
    #[Test]
    #[DataProvider('openSSLVectors')]
    public function aSeedOnlyPrivateKeyPemIsLoadedAndWrittenBack(array $vector): void
    {
        $this->requireMLDSA();
        static::assertTrue(AKPKey::isMLDSAPEM($vector['private_key_pem']));

        $values = AKPKey::loadFromPEM($vector['private_key_pem']);

        static::assertSame([
            'kty' => 'AKP',
            'alg' => $vector['algorithm'],
            'pub' => Base64UrlSafe::encodeUnpadded(hex2bin($vector['pub_hex'])),
            'priv' => Base64UrlSafe::encodeUnpadded(hex2bin($vector['seed_hex'])),
        ], $values);
        $key = new JWK($values);
        static::assertSame(trim($vector['private_key_pem']), trim(AKPKey::convertPrivateKeyToPKCS8PEM($key)));
        static::assertSame(trim($vector['private_key_pem']), trim(AKPKey::convertToPKCS8PEM($key)));
        static::assertSame(trim($vector['public_key_pem']), trim(AKPKey::convertToPKCS8PEM($key->toPublic())));
    }

    /**
     * @param array<string, mixed> $vector
     */
    #[Test]
    #[DataProvider('openSSLVectors')]
    public function theOpenSSLCommandLineSignatureVerifies(array $vector): void
    {
        $this->requireMLDSA();
        $key = new JWK(AKPKey::loadFromPEM($vector['public_key_pem']));

        static::assertTrue(AKPKey::verify($key, $vector['message'], hex2bin($vector['signature_hex'])));
        static::assertFalse(AKPKey::verify($key, $vector['message'] . 'x', hex2bin($vector['signature_hex'])));
    }

    /**
     * A "both" choice tagged [2], which 4.3.0 and 4.3.1 read, is still read, with a deprecation: the seed is taken,
     * the expanded key ignored.
     */
    #[Test]
    public function aBothFormTaggedTwoStillGivesItsSeedWithADeprecation(): void
    {
        $this->requireMLDSA();
        $seed = str_repeat("\x07", 32);
        $expanded = str_repeat("\x08", 2560);
        $both = "\xa2" . self::derLength(2 + 32 + 4 + 2560) . "\x04\x20" . $seed . "\x04\x82\x0a\x00" . $expanded;
        $pem = self::privateKeyPem('2.16.840.1.101.3.4.3.17', $both);

        $values = [];
        $deprecations = self::collectDeprecations(static function () use ($pem, &$values): void {
            $values = AKPKey::loadFromPEM($pem);
        });

        static::assertSame([
            'Since web-token/jwt-library 4.4.0: Loading an ML-DSA private key whose seed and expanded key are under a context-specific tag [2] is deprecated and will not be possible in 5.0.0. Write the key again in its seed form, or as the untagged sequence "openssl genpkey" writes.',
        ], $deprecations);
        static::assertSame(Base64UrlSafe::encodeUnpadded($seed), $values['priv']);
        static::assertSame(
            Base64UrlSafe::encodeUnpadded(AKPKey::publicKeyFromSeed('ML-DSA-44', $seed)),
            $values['pub']
        );
    }

    #[Test]
    public function anExpandedKeyOnlyPrivateKeyPemIsRefused(): void
    {
        $expanded = "\x81\x82\x0a\x00" . str_repeat("\x08", 2560);
        $pem = self::privateKeyPem('2.16.840.1.101.3.4.3.17', $expanded);
        static::assertTrue(AKPKey::isMLDSAPEM($pem));

        $this->expectException(InvalidKeyException::class);
        $this->expectExceptionMessage('not represented by its seed');
        AKPKey::loadFromPEM($pem);
    }

    #[Test]
    public function aSeedOfTheWrongLengthInAPemIsRefused(): void
    {
        $pem = self::privateKeyPem('2.16.840.1.101.3.4.3.17', "\x80\x1f" . str_repeat("\x07", 31));

        $this->expectException(InvalidKeyException::class);
        $this->expectExceptionMessage('The seed of an ML-DSA key must be 32 bytes long.');
        AKPKey::loadFromPEM($pem);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function mlDsaParameterSets(): iterable
    {
        yield 'ML-DSA-44' => ['ML-DSA-44'];
        yield 'ML-DSA-65' => ['ML-DSA-65'];
        yield 'ML-DSA-87' => ['ML-DSA-87'];
    }

    /**
     * RFC 9881 appendix C.1: the "both" form, which "openssl genpkey" writes by default, gives the values the seed form
     * gives, and the key is written back in the seed form.
     */
    #[Test]
    #[DataProvider('mlDsaParameterSets')]
    public function theBothFormOfTheRfcGivesTheValuesOfTheSeedForm(string $algorithm): void
    {
        $this->requireMLDSA();
        $seedForm = self::rfc9881Key(strtolower($algorithm) . '-seed.pem');
        $bothForm = self::rfc9881Key(strtolower($algorithm) . '-both.pem');

        $values = [];
        $deprecations = self::collectDeprecations(static function () use ($bothForm, &$values): void {
            $values = AKPKey::loadFromPEM($bothForm);
        });

        static::assertSame([], $deprecations);
        static::assertSame(AKPKey::loadFromPEM($seedForm), $values);
        static::assertSame($algorithm, $values['alg']);
        static::assertSame(
            Base64UrlSafe::encodeUnpadded(hex2bin('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f')),
            $values['priv']
        );
        static::assertSame(trim($seedForm), trim(AKPKey::convertPrivateKeyToPKCS8PEM(new JWK($values))));
    }

    /**
     * RFC 9881 appendix C.1: the expanded key alone is not a seed.
     */
    #[Test]
    #[DataProvider('mlDsaParameterSets')]
    public function theExpandedKeyFormOfTheRfcIsRefused(string $algorithm): void
    {
        $pem = self::rfc9881Key(strtolower($algorithm) . '-expanded-key.pem');
        static::assertTrue(AKPKey::isMLDSAPEM($pem));

        $this->expectException(InvalidKeyException::class);
        $this->expectExceptionMessage(
            'The ML-DSA private key is not represented by its seed, which is the only supported representation.'
        );
        AKPKey::loadFromPEM($pem);
    }

    /**
     * RFC 9881 appendix C.4: the two inconsistent expanded keys are refused as any expanded key.
     *
     * @return iterable<string, array{string}>
     */
    public static function inconsistentExpandedKeys(): iterable
    {
        yield 'tr' => ['inconsistent-expanded-key-tr.pem'];
        yield 't0' => ['inconsistent-expanded-key-t0.pem'];
    }

    #[Test]
    #[DataProvider('inconsistentExpandedKeys')]
    public function theInconsistentExpandedKeysOfTheRfcAreRefused(string $file): void
    {
        $this->expectException(InvalidKeyException::class);
        $this->expectExceptionMessage('not represented by its seed');
        AKPKey::loadFromPEM(self::rfc9881Key($file));
    }

    /**
     * RFC 9881 appendix C.4: a "both" form whose expanded key is not the one its seed expands to is malformed. The
     * errors OpenSSL queues while it refuses the key are not left for the next OpenSSL call.
     */
    #[Test]
    public function theInconsistentBothFormOfTheRfcIsRefused(): void
    {
        $this->requireMLDSA();

        try {
            AKPKey::loadFromPEM(self::rfc9881Key('inconsistent-both.pem'));
            static::fail('The inconsistent key was loaded.');
        } catch (InvalidKeyException $e) {
            static::assertSame(
                'The expanded key of the ML-DSA-44 private key is not the one its seed expands to.',
                $e->getMessage()
            );
        }
        static::assertFalse(openssl_error_string());
    }

    /**
     * An OpenSSL set to load the expanded key instead of the seed accepts the inconsistent "both" form of RFC 9881
     * appendix C.4: the public key of the loaded key is what refuses it then. The setting comes from a configuration
     * file, which only a new PHP process reads.
     */
    #[Test]
    public function theInconsistentBothFormIsRefusedWhenOpenSSLPrefersTheExpandedKey(): void
    {
        $this->requireMLDSA();
        $template = <<<'PHP'
            require %s;
            $pem = (string) file_get_contents(%s);
            $accepted = openssl_pkey_get_private($pem) !== false;
            try {
                Jose\Component\Core\Util\AKPKey::loadFromPEM($pem);
                $message = null;
            } catch (Throwable $e) {
                $message = $e->getMessage();
            }
            echo json_encode([$accepted, $message]);
            PHP;
        $script = sprintf(
            $template,
            var_export(__DIR__ . '/../../../../vendor/autoload.php', true),
            var_export(self::RFC9881 . '/inconsistent-both.pem', true)
        );
        $process = proc_open(
            [PHP_BINARY, '-r', $script],
            [
                1 => ['pipe', 'w'],
                2 => ['pipe', 'w'],
            ],
            $pipes,
            null,
            [
                'OPENSSL_CONF' => self::RFC9881 . '/openssl-prefer-expanded-key.cnf',
            ] + getenv()
        );
        static::assertTrue(is_resource($process));
        $output = (string) stream_get_contents($pipes[1]);
        $errors = (string) stream_get_contents($pipes[2]);
        proc_close($process);

        $result = json_decode($output, true);
        static::assertIsArray($result, $output . $errors);
        static::assertSame([
            true,
            'The expanded key of the ML-DSA-44 private key is not the one its seed expands to.',
        ], $result);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function malformedBothForms(): iterable
    {
        $seed = OctetString::create(str_repeat("\x07", 32));
        $expandedKey = OctetString::create(str_repeat("\x08", 2560));

        yield 'an expanded key one byte short' => [
            Sequence::create($seed, OctetString::create(str_repeat("\x08", 2559)))->toDER(),
            'The expanded key of an ML-DSA-44 private key must be 2560 bytes long.',
        ];
        yield 'a seed one byte short' => [
            Sequence::create(OctetString::create(str_repeat("\x07", 31)), $expandedKey)->toDER(),
            'The seed of an ML-DSA key must be 32 bytes long.',
        ];
        yield 'a third element' => [
            Sequence::create($seed, $expandedKey, $seed)->toDER(),
            'The ML-DSA private key must hold its seed and its expanded key only.',
        ];
    }

    #[Test]
    #[DataProvider('malformedBothForms')]
    public function aMalformedBothFormIsRefused(string $both, string $message): void
    {
        $this->expectException(InvalidKeyException::class);
        $this->expectExceptionMessage($message);
        AKPKey::loadFromPEM(self::privateKeyPem('2.16.840.1.101.3.4.3.17', $both));
    }

    #[Test]
    public function aPemOfAnotherAlgorithmIsNotAnMLDSAPem(): void
    {
        $ed25519 = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=\n-----END PUBLIC KEY-----\n";

        static::assertFalse(AKPKey::isMLDSAPEM($ed25519));
        static::assertFalse(AKPKey::isMLDSAPEM('not a PEM'));

        $this->expectException(UnsupportedAlgorithmException::class);
        AKPKey::loadFromPEM($ed25519);
    }

    #[Test]
    public function aKeyIsGeneratedFromARandomOrAGivenSeed(): void
    {
        $this->requireMLDSA();
        $random = AKPKey::generate('ML-DSA-65');
        static::assertSame('AKP', $random->get('kty'));
        static::assertSame('ML-DSA-65', $random->get('alg'));
        static::assertSame(1952, strlen(Base64UrlSafe::decodeNoPadding($random->getString('pub'))));
        static::assertSame(32, strlen(Base64UrlSafe::decodeNoPadding($random->getString('priv'))));

        $seed = Base64UrlSafe::decodeNoPadding($random->getString('priv'));
        $rebuilt = AKPKey::generate('ML-DSA-65', $seed);
        static::assertSame($random->all(), $rebuilt->all());
        static::assertNotSame($random->get('priv'), AKPKey::generate('ML-DSA-65')->get('priv'));
    }

    #[Test]
    public function aSeedOfTheWrongLengthCannotGenerateAKey(): void
    {
        $this->expectException(InvalidKeyException::class);
        $this->expectExceptionMessage('The seed of an ML-DSA key must be 32 bytes long.');

        AKPKey::generate('ML-DSA-44', str_repeat("\0", 31));
    }

    #[Test]
    public function anUnknownParameterSetCannotGenerateAKey(): void
    {
        $this->expectException(UnsupportedAlgorithmException::class);
        $this->expectExceptionMessage('The algorithm "ML-DSA-128" is not an ML-DSA algorithm.');

        AKPKey::generate('ML-DSA-128');
    }

    #[Test]
    public function aKeyWithoutAlgHasNoPemForm(): void
    {
        $this->expectException(InvalidKeyException::class);
        $this->expectExceptionMessage('The AKP key carries no "alg" parameter');

        AKPKey::convertPublicKeyToPEM(new JWK([
            'kty' => 'AKP',
            'pub' => Base64UrlSafe::encodeUnpadded(str_repeat("\x01", 1312)),
        ]));
    }

    private function requireMLDSA(): void
    {
        if (! AKPKey::supportsOpenSSL()) {
            static::markTestSkipped('This platform has no ML-DSA: PHP 8.4 and an OpenSSL 3.5 runtime are required.');
        }
    }

    /**
     * @return list<string>
     */
    private static function collectDeprecations(callable $callback): array
    {
        $deprecations = [];
        set_error_handler(static function (int $errno, string $errstr) use (&$deprecations): bool {
            $deprecations[] = $errstr;

            return true;
        }, E_USER_DEPRECATED);

        try {
            $callback();
        } finally {
            restore_error_handler();
        }

        return $deprecations;
    }

    private static function rfc9881Key(string $file): string
    {
        return (string) file_get_contents(self::RFC9881 . '/' . $file);
    }

    private static function privateKeyPem(string $oid, string $privateKeyContent): string
    {
        $der = Sequence::create(
            Integer::create(0),
            Sequence::create(
                ObjectIdentifier::create($oid)
            ),
            OctetString::create($privateKeyContent)
        )->toDER();

        return "-----BEGIN PRIVATE KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PRIVATE KEY-----\n";
    }

    private static function derLength(int $length): string
    {
        if ($length < 0x80) {
            return chr($length);
        }
        $bytes = ltrim(pack('N', $length), "\0");

        return chr(0x80 | strlen($bytes)) . $bytes;
    }
}
