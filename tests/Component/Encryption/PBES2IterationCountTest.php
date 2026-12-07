<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Encryption;

use ArrayObject;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\Exception\InvalidArgumentException;
use Jose\Component\Core\JWK;
use Jose\Component\Core\JWKSet;
use Jose\Component\Core\Util\Base64UrlSafe;
use Jose\Component\Core\Util\ECKey;
use Jose\Component\Core\Util\JsonConverter;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A128GCM;
use Jose\Component\Encryption\Algorithm\KeyEncryption\PBES2AESKW;
use Jose\Component\Encryption\Algorithm\KeyEncryption\PBES2HS256A128KW;
use Jose\Component\Encryption\DecryptionResult;
use Jose\Component\Encryption\JWEBuilder;
use Jose\Component\Encryption\JWEDecrypter;
use Jose\Component\Encryption\JWELoader;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;
use stdClass;
use Throwable;
use function array_fill;
use function array_filter;
use function array_map;
use function array_values;
use function count;
use function intdiv;
use function sprintf;
use function str_starts_with;
use const E_USER_DEPRECATED;

/**
 * @internal
 */
final class PBES2IterationCountTest extends EncryptionTestCase
{
    #[Test]
    public function recipientsAtTheCapDoNotMultiplyTheDerivations(): void
    {
        $calls = new ArrayObject();
        $jweLoader = new JWELoader(
            $this->getJWESerializerManager(),
            new JWEDecrypter(
                new AlgorithmManager([new CountingPBES2HS256A128KW($calls, PBES2AESKW::DEFAULT_MAX_COUNT)]),
                new AlgorithmManager([new A128GCM()])
            ),
            null,
            30
        );
        $token = JsonConverter::encode([
            'protected' => Base64UrlSafe::encodeUnpadded(JsonConverter::encode([
                'alg' => 'PBES2-HS256+A128KW',
                'enc' => 'A128GCM',
                'p2c' => PBES2AESKW::DEFAULT_MAX_COUNT,
                'p2s' => Base64UrlSafe::encodeUnpadded('saltsalt'),
            ])),
            'iv' => Base64UrlSafe::encodeUnpadded(str_repeat("\0", 12)),
            'ciphertext' => Base64UrlSafe::encodeUnpadded('anything'),
            'tag' => Base64UrlSafe::encodeUnpadded(str_repeat("\0", 16)),
            'recipients' => array_fill(0, 30, new stdClass()),
        ]);

        try {
            $jweLoader->loadAndDecrypt($token, $this->createPassword());
        } catch (RuntimeException $exception) {
            static::assertSame('Unable to load and decrypt the token.', $exception->getMessage());
            static::assertCount(0, $calls);

            return;
        }
        static::fail('The token has been decrypted.');
    }

    #[Test]
    public function aTokenForSeveralPasswordsIsDecrypted(): void
    {
        $passwords = [$this->createPassword(), $this->createPassword(), $this->createPassword()];
        $token = $this->createToken(new PBES2HS256A128KW(), $passwords);

        $result = $this->getJWELoaderFactory()
            ->create(['jwe_json_general'], ['PBES2-HS256+A128KW', 'A128GCM'])
            ->loadAndDecrypt($token, $passwords[2]);

        static::assertSame(2, $result->getRecipientIndex());
        static::assertSame('Live long and prosper.', $result->getJwe()->getPayload());
    }

    #[DataProvider('dataIterationCounts')]
    #[Test]
    public function theRecipientsShareTheCap(int $recipients, int $count, bool $decrypted): void
    {
        $passwords = [];
        for ($i = 0; $i < $recipients; ++$i) {
            $passwords[] = $this->createPassword();
        }
        $token = $this->createToken(new PBES2HS256A128KW(16, $count), $passwords);
        $calls = new ArrayObject();
        $jweDecrypter = new JWEDecrypter(
            new AlgorithmManager([new CountingPBES2HS256A128KW($calls, 10_000)]),
            new AlgorithmManager([new A128GCM()])
        );
        $jwe = $this->getJWESerializerManager()
            ->unserialize($token);

        static::assertSame(
            $decrypted,
            $jweDecrypter->decrypt($jwe, $passwords[$recipients - 1], $recipients - 1)
                ->isDecrypted()
        );
        static::assertCount($decrypted ? 1 : 0, $calls);
    }

    public static function dataIterationCounts(): iterable
    {
        yield 'one recipient at the cap' => [1, 10_000, true];
        yield 'two recipients at half the cap' => [2, 5_000, true];
        yield 'two recipients above half the cap' => [2, 5_001, false];
        yield 'three recipients at a third of the cap' => [3, 3_333, true];
        yield 'three recipients above a third of the cap' => [3, 3_334, false];
    }

    /**
     * The first recipient of the token is encrypted for the key named "right" of the key set. The passwords tried for
     * a recipient share its part of the maximum iteration count: the ones beyond it are not given to the algorithm.
     * A key of another type is given to it, and rejected by it, without counting.
     *
     * @param list<string> $keys
     */
    #[DataProvider('dataKeySets')]
    #[Test]
    public function thePasswordsOfAKeySetBeyondTheCapAreNotTried(
        int $recipients,
        int $count,
        array $keys,
        int $triedKeys,
        bool $decrypted
    ): void {
        $password = $this->createPassword();
        $token = $this->createToken(new PBES2HS256A128KW(16, $count), array_fill(0, $recipients, $password));
        $keySet = new JWKSet(array_map(fn (string $key): JWK => match ($key) {
            'right' => $password,
            'wrong' => $this->createPassword(),
            'EC' => ECKey::createECKey('P-256'),
            default => new JWK([
                'kty' => 'oct',
                ($key === 'sig' ? 'use' : 'alg') => $key,
                'k' => Base64UrlSafe::encodeUnpadded(random_bytes(32)),
            ]),
        }, $keys));
        $calls = new ArrayObject();
        $jweDecrypter = new JWEDecrypter(
            new AlgorithmManager([new CountingPBES2HS256A128KW($calls, 10_000)]),
            new AlgorithmManager([new A128GCM()])
        );
        $jwe = $this->getJWESerializerManager()
            ->unserialize($token);
        $errors = [];
        $onError = static function (Throwable $error) use (&$errors): void {
            $errors[] = $error;
        };

        $result = null;
        $deprecations = $this->collectDeprecations(static function () use (
            $jweDecrypter,
            $jwe,
            $keySet,
            $onError,
            &$result
        ): void {
            $result = $jweDecrypter->decrypt($jwe, $keySet, 0, null, $onError);
        });

        static::assertInstanceOf(DecryptionResult::class, $result);
        static::assertSame($decrypted, $result->isDecrypted());
        static::assertCount($triedKeys, $calls);
        static::assertSame([], $deprecations);
        $budgetErrors = array_values(array_filter(
            $errors,
            static fn (Throwable $error): bool => $error::class === InvalidArgumentException::class
                && str_starts_with($error->getMessage(), 'The maximum iteration count')
        ));
        static::assertCount($decrypted ? 0 : count($keys) - $triedKeys, $budgetErrors);
        if (! $decrypted) {
            static::assertSame(sprintf(
                'The maximum iteration count of "PBES2-HS256+A128KW" for one recipient (%d) is reached: the next keys of the key set are not tried.',
                intdiv(10_000, $recipients)
            ), $budgetErrors[0]->getMessage());
        }
    }

    public static function dataKeySets(): iterable
    {
        yield 'two passwords within the cap' => [1, 5_000, ['wrong', 'right'], 2, true];
        yield 'two passwords beyond the cap' => [1, 5_001, ['wrong', 'right'], 1, false];
        yield 'ten passwords within the cap' => [1, 1_000, [...array_fill(0, 9, 'wrong'), 'right'], 10, true];
        yield 'six passwords beyond the cap' => [1, 4_000, [...array_fill(0, 5, 'wrong'), 'right'], 2, false];
        yield 'two passwords at the cap before a third one' => [1, 5_000, ['wrong', 'wrong', 'right'], 2, false];
        yield 'decrypted by the first password' => [1, 6_000, ['right', 'wrong'], 1, true];
        yield 'keys that are not derived' => [1, 6_000, ['EC', 'HS256', 'sig', 'right'], 2, true];
        yield 'two recipients within their share' => [2, 2_500, ['wrong', 'right'], 2, true];
        yield 'two recipients beyond their share' => [2, 2_501, ['wrong', 'right'], 1, false];
    }

    /**
     * @param JWK[] $passwords
     */
    private function createToken(PBES2AESKW $algorithm, array $passwords): string
    {
        $jweBuilder = (new JWEBuilder(new AlgorithmManager([$algorithm]), new AlgorithmManager([new A128GCM()])))
            ->withPayload('Live long and prosper.')
            ->withSharedProtectedHeader([
                'alg' => 'PBES2-HS256+A128KW',
                'enc' => 'A128GCM',
            ]);
        foreach ($passwords as $password) {
            $jweBuilder = $jweBuilder->addRecipient($password);
        }

        return $this->getJWESerializerManager()
            ->serialize('jwe_json_general', $jweBuilder->build());
    }

    private function createPassword(): JWK
    {
        return new JWK([
            'kty' => 'oct',
            'k' => Base64UrlSafe::encodeUnpadded(random_bytes(32)),
        ]);
    }

    /**
     * @return list<string>
     */
    private function collectDeprecations(callable $callback): array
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
}
