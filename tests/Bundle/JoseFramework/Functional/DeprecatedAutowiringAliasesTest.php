<?php

declare(strict_types=1);

namespace Jose\Tests\Bundle\JoseFramework\Functional;

use Jose\Bundle\JoseFramework\JoseFrameworkBundle;
use Jose\Bundle\JoseFramework\Services\ClaimCheckerManager;
use Jose\Bundle\JoseFramework\Services\HeaderCheckerManager;
use Jose\Component\Checker\ClaimCheckerManagerInterface;
use Jose\Component\Checker\HeaderCheckerManagerInterface;
use Jose\Component\Encryption\JWEBuilder;
use Jose\Component\Encryption\JWEBuilderInterface;
use Jose\Component\Encryption\JWEDecrypter;
use Jose\Component\Encryption\JWEDecrypterInterface;
use Jose\Component\Encryption\JWELoader;
use Jose\Component\Encryption\JWELoaderInterface;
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
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\DependencyInjection\Compiler\ResolveReferencesToAliasesPass;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\Yaml\Yaml;
use stdClass;
use function restore_error_handler;
use function set_error_handler;
use function sprintf;
use function str_starts_with;
use const E_USER_DEPRECATED;

/**
 * The services the bundle creates from the configuration extend, until 5.0.0, the class of the library they decorate.
 * From 5.0.0 they only implement its interface, so the autowiring aliases registered for the class are deprecated: an
 * argument typed with the class will not receive the service any more.
 *
 * @internal
 */
final class DeprecatedAutowiringAliasesTest extends TestCase
{
    /**
     * @param class-string $class
     * @param class-string $interface
     */
    #[Test]
    #[DataProvider('services')]
    public function theAliasesOfTheClassAreDeprecated(string $class, string $interface): void
    {
        $container = self::loadContainer();

        $aliases = self::aliasesOf($container, $class);
        static::assertNotSame([], $aliases, sprintf('No service is aliased with "%s".', $class));
        foreach ($aliases as $id) {
            $alias = $container->getAlias($id);
            static::assertTrue($alias->isDeprecated(), sprintf('The alias "%s" is not deprecated.', $id));
            static::assertSame([
                'package' => 'web-token/jwt-framework',
                'version' => '4.4.0',
                'message' => sprintf(
                    'The "%s" autowiring alias is deprecated and will be removed in 5.0.0, where the service is no longer a "%s". Type the argument with "%s" instead.',
                    $id,
                    $class,
                    $interface
                ),
            ], $alias->getDeprecation($id));
        }
    }

    /**
     * @param class-string $class
     * @param class-string $interface
     */
    #[Test]
    #[DataProvider('services')]
    public function theAliasesOfTheInterfaceAreNotDeprecated(string $class, string $interface): void
    {
        $container = self::loadContainer();

        $aliases = self::aliasesOf($container, $interface);
        static::assertNotSame([], $aliases, sprintf('No service is aliased with "%s".', $interface));
        foreach ($aliases as $id) {
            static::assertFalse(
                $container->getAlias($id)
                    ->isDeprecated(),
                sprintf('The alias "%s" is deprecated.', $id)
            );
        }
    }

    #[Test]
    public function aServiceThatReceivesTheClassTriggersTheDeprecation(): void
    {
        $container = self::loadContainer();
        $container->setDefinition(
            'consumer',
            (new Definition(stdClass::class))->setArguments([
                new Reference(JWSBuilder::class . ' $builder1JwsBuilder'),
            ])
        );

        $deprecations = [];
        set_error_handler(static function (int $errno, string $errstr) use (&$deprecations): bool {
            $deprecations[] = $errstr;

            return true;
        }, E_USER_DEPRECATED);
        try {
            (new ResolveReferencesToAliasesPass())->process($container);
        } finally {
            restore_error_handler();
        }

        static::assertSame([
            sprintf(
                'Since web-token/jwt-framework 4.4.0: The "%s $builder1JwsBuilder" autowiring alias is deprecated and will be removed in 5.0.0, where the service is no longer a "%s". Type the argument with "%s" instead. It is being referenced by the "consumer" service.',
                JWSBuilder::class,
                JWSBuilder::class,
                JWSBuilderInterface::class
            ),
        ], $deprecations);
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

    private static function loadContainer(): ContainerBuilder
    {
        $container = new ContainerBuilder();
        $container->setParameter('kernel.debug', false);
        (new JoseFrameworkBundle())->getContainerExtension()
            ->load([Yaml::parseFile(__DIR__ . '/../config/config_test.yml')['jose']], $container);

        return $container;
    }

    /**
     * Lists the autowiring aliases of a type, those of the argument names and those of the target names.
     *
     * @return string[]
     */
    private static function aliasesOf(ContainerBuilder $container, string $type): array
    {
        $aliases = [];
        foreach ($container->getAliases() as $id => $alias) {
            if (str_starts_with($id, $type . ' $') || str_starts_with($id, '.' . $type . ' $')) {
                $aliases[] = $id;
            }
        }

        return $aliases;
    }
}
