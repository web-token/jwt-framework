<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Core;

use Jose\Bundle\JoseFramework\Services\EventDispatchingJWEDecrypter;
use Jose\Bundle\JoseFramework\Services\EventDispatchingJWELoader;
use Jose\Bundle\JoseFramework\Services\EventDispatchingJWSLoader;
use Jose\Bundle\JoseFramework\Services\EventDispatchingJWSVerifier;
use Jose\Bundle\JoseFramework\Services\EventDispatchingNestedTokenLoader;
use Jose\Component\Encryption\JWEDecrypter;
use Jose\Component\Encryption\JWEDecrypterInterface;
use Jose\Component\Encryption\JWELoader;
use Jose\Component\Encryption\JWELoaderInterface;
use Jose\Component\Encryption\Serializer\JWESerializerManager;
use Jose\Component\NestedToken\NestedTokenLoader;
use Jose\Component\NestedToken\NestedTokenLoaderInterface;
use Jose\Component\Signature\JWSLoader;
use Jose\Component\Signature\JWSLoaderInterface;
use Jose\Component\Signature\JWSVerifier;
use Jose\Component\Signature\JWSVerifierInterface;
use Jose\Component\Signature\Serializer\JWSSerializerManager;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use ReflectionClass;
use ReflectionMethod;
use function sprintf;

/**
 * The loaders, the verifier, the decrypter and the serializer managers return result objects: none of their methods
 * writes into a variable of the caller.
 *
 * @internal
 */
final class OutputParametersTest extends TestCase
{
    /**
     * @param class-string $class
     */
    #[Test]
    #[DataProvider('services')]
    public function noPublicMethodTakesAnArgumentByReference(string $class): void
    {
        $byReference = [];
        foreach ((new ReflectionClass($class))->getMethods(ReflectionMethod::IS_PUBLIC) as $method) {
            foreach ($method->getParameters() as $parameter) {
                if ($parameter->isPassedByReference()) {
                    $byReference[] = sprintf('%s::%s($%s)', $class, $method->getName(), $parameter->getName());
                }
            }
        }

        static::assertSame([], $byReference);
    }

    /**
     * @return iterable<string, array{class-string}>
     */
    public static function services(): iterable
    {
        yield 'JWSLoader' => [JWSLoader::class];
        yield 'JWSLoaderInterface' => [JWSLoaderInterface::class];
        yield 'JWSVerifier' => [JWSVerifier::class];
        yield 'JWSVerifierInterface' => [JWSVerifierInterface::class];
        yield 'JWSSerializerManager' => [JWSSerializerManager::class];
        yield 'JWEDecrypter' => [JWEDecrypter::class];
        yield 'JWEDecrypterInterface' => [JWEDecrypterInterface::class];
        yield 'JWELoader' => [JWELoader::class];
        yield 'JWELoaderInterface' => [JWELoaderInterface::class];
        yield 'JWESerializerManager' => [JWESerializerManager::class];
        yield 'NestedTokenLoader' => [NestedTokenLoader::class];
        yield 'NestedTokenLoaderInterface' => [NestedTokenLoaderInterface::class];
        yield 'EventDispatchingJWSLoader' => [EventDispatchingJWSLoader::class];
        yield 'EventDispatchingJWSVerifier' => [EventDispatchingJWSVerifier::class];
        yield 'EventDispatchingJWEDecrypter' => [EventDispatchingJWEDecrypter::class];
        yield 'EventDispatchingJWELoader' => [EventDispatchingJWELoader::class];
        yield 'EventDispatchingNestedTokenLoader' => [EventDispatchingNestedTokenLoader::class];
    }
}
