<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Core;

use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Encryption\JWEBuilder;
use Jose\Component\Encryption\Serializer\CompactSerializer as JWECompactSerializer;
use Jose\Component\Encryption\Serializer\JWESerializerManagerFactory;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\Serializer\CompactSerializer as JWSCompactSerializer;
use Jose\Component\Signature\Serializer\JWSSerializerManagerFactory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * The builders and the algorithm manager are shared services that hold no state a caller could reset or widen: the
 * builders return a new object from each of their methods and the manager is extended with with(). The serializer
 * manager factories list what they hold with aliases() only.
 *
 * @internal
 */
final class ImmutableServicesTest extends TestCase
{
    /**
     * @param class-string $class
     */
    #[Test]
    #[DataProvider('removedMethods')]
    public function theMethodIsNotPartOfTheApi(string $class, string $method): void
    {
        static::assertFalse(method_exists($class, $method));
    }

    /**
     * @return iterable<string, array{class-string, string}>
     */
    public static function removedMethods(): iterable
    {
        yield 'JWSBuilder::create()' => [JWSBuilder::class, 'create'];
        yield 'JWEBuilder::create()' => [JWEBuilder::class, 'create'];
        yield 'AlgorithmManager::add()' => [AlgorithmManager::class, 'add'];
        yield 'JWSSerializerManagerFactory::names()' => [JWSSerializerManagerFactory::class, 'names'];
        yield 'JWESerializerManagerFactory::names()' => [JWESerializerManagerFactory::class, 'names'];
    }

    #[Test]
    public function theSerializerManagerFactoriesListTheirSerializersWithAliases(): void
    {
        $jwsFactory = new JWSSerializerManagerFactory();
        $jwsFactory->add(new JWSCompactSerializer());
        $jweFactory = new JWESerializerManagerFactory();
        $jweFactory->add(new JWECompactSerializer());

        static::assertSame(['jws_compact'], $jwsFactory->aliases());
        static::assertSame(['jwe_compact'], $jweFactory->aliases());
    }
}
