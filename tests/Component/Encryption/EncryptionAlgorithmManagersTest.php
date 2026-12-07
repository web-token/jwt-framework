<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Encryption;

use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\AlgorithmManagerFactory;
use Jose\Component\Core\Exception\InvalidArgumentException;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A128GCM;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A256GCM;
use Jose\Component\Encryption\Algorithm\KeyEncryption\A128KW;
use Jose\Component\Encryption\Algorithm\KeyEncryption\A256KW;
use Jose\Component\Encryption\JWEBuilder;
use Jose\Component\Encryption\JWEBuilderFactory;
use Jose\Component\Encryption\JWEDecrypter;
use Jose\Component\Encryption\JWEDecrypterFactory;
use Jose\Component\Signature\Algorithm\HS256;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Throwable;
use function sprintf;

/**
 * The JWE builder and the JWE decrypter take the key encryption algorithm manager and the content encryption
 * algorithm manager. Their factories split the algorithms they are given into the two managers.
 *
 * @internal
 */
final class EncryptionAlgorithmManagersTest extends TestCase
{
    /**
     * @param class-string<JWEBuilder|JWEDecrypter> $class
     */
    #[Test]
    #[DataProvider('classes')]
    public function theTwoManagersAreUsedAsTheyAreGiven(string $class): void
    {
        $service = new $class(
            new AlgorithmManager([new A128KW(), new A256KW()]),
            new AlgorithmManager([new A128GCM(), new A256GCM()])
        );

        static::assertSame(['A128KW', 'A256KW'], $service->getKeyEncryptionAlgorithmManager()->list());
        static::assertSame(['A128GCM', 'A256GCM'], $service->getContentEncryptionAlgorithmManager()->list());
    }

    /**
     * @param class-string<JWEBuilder|JWEDecrypter> $class
     */
    #[Test]
    #[DataProvider('classes')]
    public function aKeyEncryptionManagerWithAnotherAlgorithmIsRejected(string $class): void
    {
        $exception = self::exceptionOf(static fn (): object => new $class(
            new AlgorithmManager([new A128KW(), new A128GCM(), new HS256()]),
            new AlgorithmManager([new A256GCM()])
        ));

        static::assertSame(InvalidArgumentException::class, $exception::class);
        static::assertSame(sprintf(
            'The key encryption algorithm manager given to "%s" contains algorithms that are not key encryption algorithms: A128GCM, HS256.',
            $class
        ), $exception->getMessage());
    }

    /**
     * @param class-string<JWEBuilder|JWEDecrypter> $class
     */
    #[Test]
    #[DataProvider('classes')]
    public function aContentEncryptionManagerWithAnotherAlgorithmIsRejected(string $class): void
    {
        $exception = self::exceptionOf(static fn (): object => new $class(
            new AlgorithmManager([new A128KW()]),
            new AlgorithmManager([new A256GCM(), new A256KW()])
        ));

        static::assertSame(InvalidArgumentException::class, $exception::class);
        static::assertSame(sprintf(
            'The content encryption algorithm manager given to "%s" contains algorithms that are not content encryption algorithms: A256KW.',
            $class
        ), $exception->getMessage());
    }

    #[Test]
    public function theFactoriesSplitTheAlgorithms(): void
    {
        $algorithmManagerFactory = new AlgorithmManagerFactory([new A128KW(), new A128GCM(), new HS256()]);
        $builder = (new JWEBuilderFactory($algorithmManagerFactory))->create(['A128GCM', 'A128KW']);
        $decrypter = (new JWEDecrypterFactory($algorithmManagerFactory))->create(['A128KW', 'A128GCM']);

        static::assertSame(['A128KW'], $builder->getKeyEncryptionAlgorithmManager()->list());
        static::assertSame(['A128GCM'], $builder->getContentEncryptionAlgorithmManager()->list());
        static::assertSame(['A128KW'], $decrypter->getKeyEncryptionAlgorithmManager()->list());
        static::assertSame(['A128GCM'], $decrypter->getContentEncryptionAlgorithmManager()->list());
    }

    /**
     * @param class-string<JWEBuilder|JWEDecrypter> $class
     */
    #[Test]
    #[DataProvider('classes')]
    public function theFactoriesRejectTheAlgorithmsThatAreNotEncryptionAlgorithms(string $class): void
    {
        $algorithmManagerFactory = new AlgorithmManagerFactory([new A128KW(), new A128GCM(), new HS256()]);
        $factory = $class === JWEBuilder::class
            ? new JWEBuilderFactory($algorithmManagerFactory)
            : new JWEDecrypterFactory($algorithmManagerFactory);

        $exception = self::exceptionOf(static fn (): object => $factory->create(['A128KW', 'A128GCM', 'HS256']));

        static::assertSame(InvalidArgumentException::class, $exception::class);
        static::assertSame(sprintf(
            'The algorithm manager given to "%s" contains algorithms that are neither key encryption nor content encryption algorithms: HS256.',
            $class
        ), $exception->getMessage());
    }

    /**
     * @return iterable<string, array{class-string<JWEBuilder|JWEDecrypter>}>
     */
    public static function classes(): iterable
    {
        yield 'builder' => [JWEBuilder::class];
        yield 'decrypter' => [JWEDecrypter::class];
    }

    /**
     * @param callable(): mixed $callback
     */
    private static function exceptionOf(callable $callback): Throwable
    {
        try {
            $callback();
        } catch (Throwable $exception) {
            return $exception;
        }

        static::fail('No exception was thrown.');
    }
}
