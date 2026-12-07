<?php

declare(strict_types=1);

namespace Jose\Tests\Bundle\JoseFramework\Functional;

use Jose\Bundle\JoseFramework\Services\ClaimCheckerManagerFactory;
use Jose\Bundle\JoseFramework\Services\EventDispatchingClaimCheckerManager;
use Jose\Bundle\JoseFramework\Services\EventDispatchingHeaderCheckerManager;
use Jose\Bundle\JoseFramework\Services\EventDispatchingJWEBuilder;
use Jose\Bundle\JoseFramework\Services\EventDispatchingJWEDecrypter;
use Jose\Bundle\JoseFramework\Services\EventDispatchingJWELoader;
use Jose\Bundle\JoseFramework\Services\EventDispatchingJWSBuilder;
use Jose\Bundle\JoseFramework\Services\EventDispatchingJWSLoader;
use Jose\Bundle\JoseFramework\Services\EventDispatchingJWSVerifier;
use Jose\Bundle\JoseFramework\Services\EventDispatchingNestedTokenBuilder;
use Jose\Bundle\JoseFramework\Services\EventDispatchingNestedTokenLoader;
use Jose\Bundle\JoseFramework\Services\HeaderCheckerManagerFactory;
use Jose\Bundle\JoseFramework\Services\JWEBuilderFactory;
use Jose\Bundle\JoseFramework\Services\JWEDecrypterFactory;
use Jose\Bundle\JoseFramework\Services\JWELoaderFactory;
use Jose\Bundle\JoseFramework\Services\JWSBuilderFactory;
use Jose\Bundle\JoseFramework\Services\JWSLoaderFactory;
use Jose\Bundle\JoseFramework\Services\JWSVerifierFactory;
use Jose\Bundle\JoseFramework\Services\NestedTokenBuilderFactory;
use Jose\Bundle\JoseFramework\Services\NestedTokenLoaderFactory;
use Jose\Component\Checker\ClaimCheckerManagerInterface;
use Jose\Component\Checker\HeaderCheckerManagerInterface;
use Jose\Component\Encryption\JWEBuilderInterface;
use Jose\Component\Encryption\JWEDecrypterInterface;
use Jose\Component\Encryption\JWELoaderInterface;
use Jose\Component\NestedToken\NestedTokenBuilderInterface;
use Jose\Component\NestedToken\NestedTokenLoaderInterface;
use Jose\Component\Signature\JWSBuilderInterface;
use Jose\Component\Signature\JWSLoaderInterface;
use Jose\Component\Signature\JWSVerifierInterface;
use Jose\Tests\Bundle\JoseFramework\WebTestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use ReflectionMethod;
use ReflectionNamedType;
use function class_exists;

/**
 * The bundle wraps the services of the library in the event dispatching decorators: its factories declare the
 * interface of the service they create, the services of the configuration are the decorators, and the subclasses
 * of the library services that dispatched the events before are gone.
 *
 * @internal
 */
final class EventDispatchingServicesTest extends WebTestCase
{
    /**
     * @param class-string $factory
     * @param class-string $interface
     */
    #[Test]
    #[DataProvider('factories')]
    public function theFactoryDeclaresTheInterfaceOfTheService(string $factory, string $interface): void
    {
        $returnType = (new ReflectionMethod($factory, 'create'))->getReturnType();

        static::assertInstanceOf(ReflectionNamedType::class, $returnType);
        static::assertSame($interface, $returnType->getName());
    }

    /**
     * @return iterable<string, array{class-string, class-string}>
     */
    public static function factories(): iterable
    {
        yield 'JWS builder' => [JWSBuilderFactory::class, JWSBuilderInterface::class];
        yield 'JWS verifier' => [JWSVerifierFactory::class, JWSVerifierInterface::class];
        yield 'JWS loader' => [JWSLoaderFactory::class, JWSLoaderInterface::class];
        yield 'JWE builder' => [JWEBuilderFactory::class, JWEBuilderInterface::class];
        yield 'JWE decrypter' => [JWEDecrypterFactory::class, JWEDecrypterInterface::class];
        yield 'JWE loader' => [JWELoaderFactory::class, JWELoaderInterface::class];
        yield 'Nested token builder' => [NestedTokenBuilderFactory::class, NestedTokenBuilderInterface::class];
        yield 'Nested token loader' => [NestedTokenLoaderFactory::class, NestedTokenLoaderInterface::class];
        yield 'Claim checker manager' => [ClaimCheckerManagerFactory::class, ClaimCheckerManagerInterface::class];
        yield 'Header checker manager' => [HeaderCheckerManagerFactory::class, HeaderCheckerManagerInterface::class];
    }

    /**
     * @param class-string $decorator
     */
    #[Test]
    #[DataProvider('services')]
    public function theServiceOfTheConfigurationIsTheDecorator(string $serviceId, string $decorator): void
    {
        static::ensureKernelShutdown();
        $container = static::createClient()->getContainer();

        $service = $container->get($serviceId);

        static::assertIsObject($service);
        static::assertSame($service::class, $decorator);
    }

    /**
     * @return iterable<string, array{string, class-string}>
     */
    public static function services(): iterable
    {
        yield 'JWS builder' => ['jose.jws_builder.builder1', EventDispatchingJWSBuilder::class];
        yield 'JWS verifier' => ['jose.jws_verifier.loader1', EventDispatchingJWSVerifier::class];
        yield 'JWS loader' => ['jose.jws_loader.jws_loader1', EventDispatchingJWSLoader::class];
        yield 'JWE builder' => ['jose.jwe_builder.builder1', EventDispatchingJWEBuilder::class];
        yield 'JWE decrypter' => ['jose.jwe_decrypter.loader1', EventDispatchingJWEDecrypter::class];
        yield 'JWE loader' => ['jose.jwe_loader.jwe_loader1', EventDispatchingJWELoader::class];
        yield 'Nested token builder' => [
            'jose.nested_token_builder.nested_token_builder_1',
            EventDispatchingNestedTokenBuilder::class,
        ];
        yield 'Nested token loader' => [
            'jose.nested_token_loader.nested_token_loader_1',
            EventDispatchingNestedTokenLoader::class,
        ];
        yield 'Claim checker manager' => ['jose.claim_checker.checker1', EventDispatchingClaimCheckerManager::class];
        yield 'Header checker manager' => ['jose.header_checker.checker1', EventDispatchingHeaderCheckerManager::class];
    }

    #[Test]
    #[DataProvider('removedSubclasses')]
    public function theSubclassIsRemoved(string $class): void
    {
        static::assertFalse(class_exists($class));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function removedSubclasses(): iterable
    {
        foreach ([
            'JWSBuilder',
            'JWSVerifier',
            'JWSLoader',
            'JWEBuilder',
            'JWEDecrypter',
            'JWELoader',
            'NestedTokenBuilder',
            'NestedTokenLoader',
            'ClaimCheckerManager',
            'HeaderCheckerManager',
        ] as $name) {
            yield $name => ['Jose\Bundle\JoseFramework\Services\\' . $name];
        }
    }
}
