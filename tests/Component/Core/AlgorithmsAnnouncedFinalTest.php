<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Core;

use Jose\Component\Signature\Algorithm\ES256K;
use Jose\Rsa15\KeyEncryption\RSA15;
use Jose\Unsecured\Signature\None;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use ReflectionClass;

/**
 * The three algorithms that 4.x leaves open only for a deprecated subclass are final in 5.0.0. The "@final" tag is how
 * that is announced: Symfony's DebugClassLoader reports the classes of another vendor that extend them.
 *
 * @internal
 */
final class AlgorithmsAnnouncedFinalTest extends TestCase
{
    /**
     * @return iterable<string, array{class-string}>
     */
    public static function algorithms(): iterable
    {
        yield 'none' => [None::class];
        yield 'RSA1_5' => [RSA15::class];
        yield 'ES256K' => [ES256K::class];
    }

    /**
     * @param class-string $class
     */
    #[Test]
    #[DataProvider('algorithms')]
    public function theAlgorithmIsAnnouncedFinal(string $class): void
    {
        $docComment = (new ReflectionClass($class))->getDocComment();

        static::assertIsString($docComment);
        static::assertMatchesRegularExpression('/^\s*\*\s*@final The class will be final in 5\.0\.0: /m', $docComment);
    }
}
