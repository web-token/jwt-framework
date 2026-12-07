<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Core;

use Jose\Component\Core\JWK;
use Jose\Component\Core\JWKSet;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use ReflectionClass;

/**
 * A key and a key set are final and readonly: their state is the one given to the constructor.
 *
 * @internal
 */
final class SealedKeysTest extends TestCase
{
    /**
     * @return iterable<string, array{class-string}>
     */
    public static function keyClasses(): iterable
    {
        yield 'JWK' => [JWK::class];
        yield 'JWKSet' => [JWKSet::class];
    }

    /**
     * @param class-string $class
     */
    #[Test]
    #[DataProvider('keyClasses')]
    public function theClassIsFinalAndReadonly(string $class): void
    {
        $reflection = new ReflectionClass($class);

        static::assertTrue($reflection->isFinal());
        static::assertTrue($reflection->isReadOnly());
    }
}
