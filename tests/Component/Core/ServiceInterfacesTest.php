<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Core;

use Jose\Component\Checker\ClaimCheckerManager;
use Jose\Component\Checker\ClaimCheckerManagerInterface;
use Jose\Component\Checker\HeaderCheckerManager;
use Jose\Component\Checker\HeaderCheckerManagerInterface;
use Jose\Component\Encryption\JWEBuilder;
use Jose\Component\Encryption\JWEBuilderInterface;
use Jose\Component\Encryption\JWEDecrypter;
use Jose\Component\Encryption\JWEDecrypterInterface;
use Jose\Component\Encryption\JWELoader;
use Jose\Component\Encryption\JWELoaderInterface;
use Jose\Component\Encryption\Serializer\JWESerializerManager;
use Jose\Component\NestedToken\NestedTokenBuilder;
use Jose\Component\NestedToken\NestedTokenBuilderInterface;
use Jose\Component\NestedToken\NestedTokenLoader;
use Jose\Component\NestedToken\NestedTokenLoaderInterface;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\JWSBuilderInterface;
use Jose\Component\Signature\JWSLoader;
use Jose\Component\Signature\JWSLoaderInterface;
use Jose\Component\Signature\JWSVerifier;
use Jose\Component\Signature\JWSVerifierInterface;
use Jose\Component\Signature\Serializer\JWSSerializerManager;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use ReflectionClass;
use function is_a;

/**
 * The services of the library are final: they carry an interface, so that they can be decorated instead.
 *
 * @internal
 */
final class ServiceInterfacesTest extends TestCase
{
    #[Test]
    #[DataProvider('services')]
    public function theServiceImplementsItsInterface(string $service, string $interface): void
    {
        static::assertTrue(is_a($service, $interface, true));
    }

    /**
     * @param class-string $service
     */
    #[Test]
    #[DataProvider('services')]
    public function theServiceIsFinal(string $service): void
    {
        static::assertTrue((new ReflectionClass($service))->isFinal());
    }

    /**
     * @return iterable<string, array{class-string, class-string}>
     */
    public static function services(): iterable
    {
        yield 'JWS builder' => [JWSBuilder::class, JWSBuilderInterface::class];
        yield 'JWS verifier' => [JWSVerifier::class, JWSVerifierInterface::class];
        yield 'JWS loader' => [JWSLoader::class, JWSLoaderInterface::class];
        yield 'JWE builder' => [JWEBuilder::class, JWEBuilderInterface::class];
        yield 'JWE decrypter' => [JWEDecrypter::class, JWEDecrypterInterface::class];
        yield 'JWE loader' => [JWELoader::class, JWELoaderInterface::class];
        yield 'Nested token builder' => [NestedTokenBuilder::class, NestedTokenBuilderInterface::class];
        yield 'Nested token loader' => [NestedTokenLoader::class, NestedTokenLoaderInterface::class];
        yield 'Claim checker manager' => [ClaimCheckerManager::class, ClaimCheckerManagerInterface::class];
        yield 'Header checker manager' => [HeaderCheckerManager::class, HeaderCheckerManagerInterface::class];
    }

    #[Test]
    public function theLoadersAcceptAnyImplementationOfTheInterfaces(): void
    {
        $jwsLoader = new JWSLoader(
            new JWSSerializerManager([]),
            static::createStub(JWSVerifierInterface::class),
            static::createStub(HeaderCheckerManagerInterface::class)
        );
        $jweLoader = new JWELoader(
            new JWESerializerManager([]),
            static::createStub(JWEDecrypterInterface::class),
            static::createStub(HeaderCheckerManagerInterface::class)
        );

        static::assertInstanceOf(JWSVerifierInterface::class, $jwsLoader->getJwsVerifier());
        static::assertInstanceOf(JWEDecrypterInterface::class, $jweLoader->getJweDecrypter());

        $nestedTokenLoader = new NestedTokenLoader($jweLoader, $jwsLoader);
        $nestedTokenBuilder = new NestedTokenBuilder(
            static::createStub(JWEBuilderInterface::class),
            new JWESerializerManager([]),
            static::createStub(JWSBuilderInterface::class),
            new JWSSerializerManager([])
        );

        static::assertInstanceOf(NestedTokenLoaderInterface::class, $nestedTokenLoader);
        static::assertInstanceOf(NestedTokenBuilderInterface::class, $nestedTokenBuilder);
    }
}
