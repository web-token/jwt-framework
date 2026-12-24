<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Encryption;

use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\Exception\InvalidArgumentException;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A128GCM;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A256GCM;
use Jose\Component\Encryption\Algorithm\KeyEncryption\A128KW;
use Jose\Component\Encryption\Algorithm\KeyEncryption\A256KW;
use Jose\Component\Encryption\JWEBuilder;
use Jose\Component\Encryption\JWEDecrypter;
use Jose\Component\Signature\Algorithm\HS256;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Throwable;
use function sprintf;

/**
 * The JWE builder and the JWE decrypter accept the key encryption algorithm manager and the content encryption
 * algorithm manager as two arguments, the form of their constructors in 5.0.0. The second one is read with
 * func_get_arg(1) until then.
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

    /**
     * A second argument that is not an algorithm manager, null for instance, keeps the single manager form.
     *
     * @param class-string<JWEBuilder|JWEDecrypter> $class
     */
    #[Test]
    #[DataProvider('classes')]
    public function aSecondArgumentThatIsNotAManagerKeepsTheSingleManagerForm(string $class): void
    {
        $service = new $class(new AlgorithmManager([new A128KW(), new A128GCM()]), null);

        static::assertSame(['A128KW'], $service->getKeyEncryptionAlgorithmManager()->list());
        static::assertSame(['A128GCM'], $service->getContentEncryptionAlgorithmManager()->list());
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
