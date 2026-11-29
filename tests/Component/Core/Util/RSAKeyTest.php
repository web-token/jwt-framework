<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Core\Util;

use Brick\Math\Internal\Calculator;
use Brick\Math\Internal\Calculator\NativeCalculator;
use Brick\Math\Internal\CalculatorRegistry;
use InvalidArgumentException;
use Jose\Component\Core\Exception\RuntimeException;
use Jose\Component\Core\JWK;
use Jose\Component\Core\Util\Base64UrlSafe;
use Jose\Component\Core\Util\BigInteger;
use Jose\Component\Core\Util\RSAKey;
use Jose\Component\Encryption\Algorithm\KeyEncryption\RSAOAEP256;
use Jose\Component\Signature\Algorithm\PS256;
use Jose\Component\Signature\Algorithm\RS256;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function array_flip;
use function array_intersect_key;
use function chr;
use function ord;
use function sprintf;
use function str_repeat;
use function strlen;
use const OPENSSL_KEYTYPE_RSA;
use const STR_PAD_LEFT;

/**
 * @internal
 */
final class RSAKeyTest extends TestCase
{
    protected function tearDown(): void
    {
        self::useCalculator(null);
    }

    #[Test]
    public function theLargestKeysAreAccepted(): void
    {
        static::assertSame(2048, RSAKey::createFromJWK(self::key(2048, 8))->getModulusLength());
        static::assertSame(385, RSAKey::createFromJWK(self::key(385, 8))->getModulusLength());
        static::assertSame(384, RSAKey::createFromJWK(self::key(384, 8))->getModulusLength());
        static::assertSame(256, RSAKey::createFromJWK(self::key(256, 8))->getModulusLength());
        static::assertSame(4, RSAKey::createFromJWK(self::key(4, 4))->getModulusLength());
    }

    #[Test]
    #[DataProvider('oversizedKeys')]
    public function aKeyBeyondTheLimitsIsRejected(
        int $modulusLength,
        int $exponentLength,
        string $member
    ): void {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(sprintf('The key parameter "%s" is too long.', $member));

        RSAKey::createFromJWK(self::key($modulusLength, $exponentLength));
    }

    /**
     * @return iterable<string, array{int, int, string}>
     */
    public static function oversizedKeys(): iterable
    {
        yield 'modulus of 16392 bits' => [2049, 3, 'n'];
        yield 'exponent of 72 bits, modulus of 16384 bits' => [2048, 9, 'e'];
        yield 'exponent of 72 bits, modulus of 3080 bits' => [385, 9, 'e'];
        yield 'exponent of 72 bits, modulus of 3072 bits' => [384, 9, 'e'];
        yield 'exponent of 72 bits, modulus of 2048 bits' => [256, 9, 'e'];
        yield 'exponent as long as a modulus of 3072 bits' => [384, 384, 'e'];
        yield 'exponent longer than a modulus of 32 bits' => [4, 5, 'e'];
    }

    #[Test]
    public function leadingZeroBytesAreNotCounted(): void
    {
        $key = self::key(2048, 8);
        $padded = new JWK([
            'kty' => 'RSA',
            'n' => Base64UrlSafe::encodeUnpadded("\0" . Base64UrlSafe::decodeNoPadding($key->get('n'))),
            'e' => Base64UrlSafe::encodeUnpadded(str_repeat("\0", 8) . Base64UrlSafe::decodeNoPadding($key->get('e'))),
        ]);

        static::assertSame(2048, RSAKey::createFromJWK($padded)->getModulusLength());
        static::assertSame(RSAKey::createFromJWK($key)->toPEM(), RSAKey::createFromJWK($padded)->toPEM());
    }

    /**
     * @param callable(JWK): mixed $operation
     */
    #[Test]
    #[DataProvider('operations')]
    public function everyAlgorithmRejectsTheKeyBeforeComputingWithIt(callable $operation): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The key parameter "e" is too long.');

        $operation(self::key(2048, 2048));
    }

    /**
     * @return iterable<string, array{callable(JWK): mixed}>
     */
    public static function operations(): iterable
    {
        yield 'RS256' => [
            static fn (JWK $key): bool => (new RS256())->verify($key, 'input', str_repeat("\1", 2048)),
        ];
        yield 'PS256' => [
            static fn (JWK $key): bool => (new PS256())->verify($key, 'input', str_repeat("\1", 2048)),
        ];
        yield 'RSA-OAEP-256' => [
            static function (JWK $key): string {
                $additionalHeader = [];

                return (new RSAOAEP256())->encryptKey($key, str_repeat("\1", 32), [], $additionalHeader);
            },
        ];
    }

    #[Test]
    public function theRsaPkcs1AlgorithmsDoNotConvertTheKeyIntoBigIntegers(): void
    {
        [$key] = self::generateKey(4096);
        self::useCalculator(new NativeCalculator());
        $start = self::cpuTime();

        $signature = (new RS256())->sign($key, 'input');
        $verified = (new RS256())->verify($key->toPublic(), 'input', $signature);

        static::assertTrue($verified);
        static::assertLessThan(1, self::cpuTime() - $start);
    }

    #[Test]
    public function thePemHoldsTheMembersOfTheKey(): void
    {
        [$key, $members] = self::generateKey(2048);

        $private = openssl_pkey_get_private(RSAKey::createFromJWK($key)->toPEM());
        $public = openssl_pkey_get_public(RSAKey::createFromJWK($key->toPublic())->toPEM());

        static::assertNotFalse($private);
        static::assertNotFalse($public);
        static::assertSame($members, openssl_pkey_get_details($private)['rsa'] ?? null);
        static::assertSame([
            'n' => $members['n'],
            'e' => $members['e'],
        ], openssl_pkey_get_details($public)['rsa'] ?? null);
    }

    #[Test]
    public function thePublicOperationIsTheModularExponentiationOfTheInput(): void
    {
        [$key, $members] = self::generateKey(2048);
        $modulus = $members['n'];
        $public = RSAKey::createFromJWK($key->toPublic());
        $private = RSAKey::createFromJWK($key);

        foreach ([
            str_repeat("\0", 256),
            str_repeat("\0", 255) . "\1",
            substr($modulus, 0, -1) . chr(ord($modulus[-1]) - 1),
            "\0" . random_bytes(255),
            "\0" . random_bytes(255),
        ] as $input) {
            $expected = RSAKey::exponentiate($public, BigInteger::createFromBinaryString($input))->toBytes();
            $expected = str_pad($expected, 256, "\0", STR_PAD_LEFT);

            static::assertSame($expected, RSAKey::applyPublicKey($public, $input));
            static::assertSame($expected, RSAKey::applyPublicKey($private, $input));
        }
    }

    /**
     * @param callable(string): string $input
     */
    #[Test]
    #[DataProvider('nonRepresentatives')]
    public function aValueThatIsNotARepresentativeIsRejected(callable $input): void
    {
        [$key, $members] = self::generateKey(2048);

        $this->expectException(RuntimeException::class);

        RSAKey::applyPublicKey(RSAKey::createFromJWK($key->toPublic()), $input($members['n']));
    }

    /**
     * @return iterable<string, array{callable(string): string}>
     */
    public static function nonRepresentatives(): iterable
    {
        yield 'the modulus' => [
            static fn (string $modulus): string => $modulus,
        ];
        yield 'above the modulus' => [
            static fn (string $modulus): string => str_repeat("\xFF", strlen($modulus)),
        ];
        yield 'shorter than the modulus' => [
            static fn (string $modulus): string => substr($modulus, 1),
        ];
        yield 'longer than the modulus' => [
            static fn (string $modulus): string => "\0" . $modulus,
        ];
    }

    /**
     * @param list<string> $members
     */
    #[Test]
    #[DataProvider('privateKeyMembers')]
    public function thePrivateOperationIsTheModularExponentiationOfTheInput(array $members): void
    {
        [$key, $values] = self::generateKey(2048);
        $modulus = $values['n'];
        $public = RSAKey::createFromJWK($key->toPublic());
        $private = RSAKey::createFromJWK(new JWK(array_intersect_key($key->all(), array_flip(['kty', ...$members]))));

        foreach ([
            str_repeat("\0", 256),
            str_repeat("\0", 255) . "\1",
            substr($modulus, 0, -1) . chr(ord($modulus[-1]) - 1),
            "\0" . random_bytes(255),
            "\0" . random_bytes(255),
        ] as $input) {
            $expected = RSAKey::exponentiate($private, BigInteger::createFromBinaryString($input))->toBytes();
            $expected = str_pad($expected, 256, "\0", STR_PAD_LEFT);

            static::assertSame($expected, RSAKey::applyPrivateKey($private, $input));
            static::assertSame($input, RSAKey::applyPublicKey($public, RSAKey::applyPrivateKey($private, $input)));
        }
    }

    /**
     * @return iterable<string, array{list<string>}>
     */
    public static function privateKeyMembers(): iterable
    {
        yield 'every member' => [['n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qi']];
        yield 'without the CRT members' => [['n', 'e', 'd']];
        yield 'with only some of the CRT members' => [['n', 'e', 'd', 'p', 'q']];
    }

    /**
     * @param callable(string): string $input
     */
    #[Test]
    #[DataProvider('nonRepresentatives')]
    public function aValueThatIsNotARepresentativeIsRejectedByThePrivateKey(callable $input): void
    {
        [$key, $members] = self::generateKey(2048);

        $this->expectException(RuntimeException::class);

        RSAKey::applyPrivateKey(RSAKey::createFromJWK($key), $input($members['n']));
    }

    #[Test]
    public function rsaOaepDecryptionDoesNotDependOnTheCalculator(): void
    {
        [$key] = self::generateKey(4096);
        $cek = random_bytes(32);
        $additionalHeader = [];
        $encryptedKey = (new RSAOAEP256())->encryptKey($key->toPublic(), $cek, [], $additionalHeader);
        self::useCalculator(new NativeCalculator());
        $start = self::cpuTime();

        $decrypted = (new RSAOAEP256())->decryptKey($key, $encryptedKey, []);
        $elapsed = self::cpuTime() - $start;
        self::useCalculator(null);

        static::assertSame($cek, $decrypted);
        static::assertLessThan(1, $elapsed);
    }

    #[Test]
    public function rsaPssSigningDoesNotDependOnTheCalculator(): void
    {
        [$key] = self::generateKey(4096);
        self::useCalculator(new NativeCalculator());
        $start = self::cpuTime();

        $signature = (new PS256())->sign($key, 'input');
        $elapsed = self::cpuTime() - $start;
        self::useCalculator(null);

        static::assertTrue((new PS256())->verify($key->toPublic(), 'input', $signature));
        static::assertLessThan(1, $elapsed);
    }

    #[Test]
    public function rsaPssVerificationAndRsaOaepEncryptionDoNotDependOnTheCalculator(): void
    {
        [$key] = self::generateKey(4096);
        $signature = (new PS256())->sign($key, 'input');
        $cek = random_bytes(32);
        self::useCalculator(new NativeCalculator());
        $start = self::cpuTime();

        $verified = (new PS256())->verify($key->toPublic(), 'input', $signature);
        $additionalHeader = [];
        $encryptedKey = (new RSAOAEP256())->encryptKey($key->toPublic(), $cek, [], $additionalHeader);
        $elapsed = self::cpuTime() - $start;
        self::useCalculator(null);

        static::assertTrue($verified);
        static::assertLessThan(1, $elapsed);
        static::assertSame($cek, (new RSAOAEP256())->decryptKey($key, $encryptedKey, []));
    }

    private static function key(int $modulusLength, int $exponentLength): JWK
    {
        return new JWK([
            'kty' => 'RSA',
            'n' => Base64UrlSafe::encodeUnpadded(str_repeat("\xFF", $modulusLength)),
            'e' => Base64UrlSafe::encodeUnpadded(str_repeat("\xFF", $exponentLength)),
        ]);
    }

    /**
     * @return array{JWK, array<string, string>}
     */
    private static function generateKey(int $bits): array
    {
        $resource = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
            'private_key_bits' => $bits,
        ]);
        static::assertNotFalse($resource);
        $details = openssl_pkey_get_details($resource);
        static::assertIsArray($details);
        $values = [
            'kty' => 'RSA',
        ];
        foreach ([
            'n' => 'n',
            'e' => 'e',
            'd' => 'd',
            'p' => 'p',
            'q' => 'q',
            'dp' => 'dmp1',
            'dq' => 'dmq1',
            'qi' => 'iqmp',
        ] as $member => $name) {
            $values[$member] = Base64UrlSafe::encodeUnpadded($details['rsa'][$name]);
        }

        return [new JWK($values), $details['rsa']];
    }

    private static function useCalculator(?Calculator $calculator): void
    {
        if (class_exists(CalculatorRegistry::class)) {
            CalculatorRegistry::set($calculator);

            return;
        }
        Calculator::set($calculator);
    }

    private static function cpuTime(): float
    {
        $usage = getrusage();
        $seconds = $usage['ru_utime.tv_sec'] + $usage['ru_stime.tv_sec'];

        return $seconds + ($usage['ru_utime.tv_usec'] + $usage['ru_stime.tv_usec']) / 1e6;
    }
}
