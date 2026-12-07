<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Encryption;

use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\Exception\InvalidArgumentException;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A128GCM;
use Jose\Component\Encryption\Algorithm\KeyEncryption\A128KW;
use Jose\Component\Encryption\JWEBuilder;
use Jose\Component\Encryption\JWEDecrypter;
use Jose\Component\Signature\Algorithm\HS256;
use Jose\Component\Signature\Algorithm\HS512;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Throwable;
use function sprintf;
use const E_USER_DEPRECATED;

/**
 * The JWE builder and the JWE decrypter receive a single algorithm manager they split in two: the key encryption
 * algorithms and the content encryption algorithms. An algorithm that is neither is rejected.
 *
 * @internal
 */
final class EncryptionAlgorithmManagerSplitTest extends TestCase
{
    #[Test]
    public function theBuilderSplitsTheAlgorithmManager(): void
    {
        $builder = new JWEBuilder(new AlgorithmManager([new A128KW(), new A128GCM()]));

        static::assertSame(['A128KW'], $builder->getKeyEncryptionAlgorithmManager()->list());
        static::assertSame(['A128GCM'], $builder->getContentEncryptionAlgorithmManager()->list());
    }

    #[Test]
    public function theDecrypterSplitsTheAlgorithmManager(): void
    {
        $decrypter = new JWEDecrypter(new AlgorithmManager([new A128KW(), new A128GCM()]));

        static::assertSame(['A128KW'], $decrypter->getKeyEncryptionAlgorithmManager()->list());
        static::assertSame(['A128GCM'], $decrypter->getContentEncryptionAlgorithmManager()->list());
    }

    #[Test]
    public function noDeprecationIsTriggeredWhenAllTheAlgorithmsAreEncryptionAlgorithms(): void
    {
        $algorithmManager = new AlgorithmManager([new A128KW(), new A128GCM()]);

        $deprecations = $this->collectDeprecations(static function () use ($algorithmManager): void {
            new JWEBuilder($algorithmManager);
            new JWEDecrypter($algorithmManager);
        });

        static::assertSame([], $deprecations);
    }

    #[Test]
    public function theBuilderRejectsTheAlgorithmsThatAreNotEncryptionAlgorithms(): void
    {
        $algorithmManager = new AlgorithmManager([new A128KW(), new A128GCM(), new HS256()]);

        $exception = $this->catchException(static fn (): JWEBuilder => new JWEBuilder($algorithmManager));

        static::assertSame(InvalidArgumentException::class, $exception::class);
        static::assertSame(
            sprintf(
                'The algorithm manager given to "%s" contains algorithms that are neither key encryption nor content encryption algorithms: HS256.',
                JWEBuilder::class
            ),
            $exception->getMessage()
        );
    }

    #[Test]
    public function theDecrypterRejectsTheAlgorithmsThatAreNotEncryptionAlgorithms(): void
    {
        $algorithmManager = new AlgorithmManager([new HS256(), new A128KW(), new HS512(), new A128GCM()]);

        $exception = $this->catchException(static fn (): JWEDecrypter => new JWEDecrypter($algorithmManager));

        static::assertSame(InvalidArgumentException::class, $exception::class);
        static::assertSame(
            sprintf(
                'The algorithm manager given to "%s" contains algorithms that are neither key encryption nor content encryption algorithms: HS256, HS512.',
                JWEDecrypter::class
            ),
            $exception->getMessage()
        );
    }

    /**
     * @param callable(): mixed $callback
     */
    private function catchException(callable $callback): Throwable
    {
        try {
            $callback();
        } catch (Throwable $exception) {
            return $exception;
        }

        static::fail('No exception was thrown.');
    }

    /**
     * @param callable(): void $callback
     *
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
