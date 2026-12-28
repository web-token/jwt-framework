<?php

declare(strict_types=1);

namespace Jose\Tests\Bundle\JoseFramework\Functional;

use Composer\Autoload\ClassLoader;
use Jose\Component\Core\AlgorithmManagerFactory;
use Jose\Component\Core\Exception\MissingDependencyException;
use Jose\Component\Core\JWK;
use Jose\Component\KeyManagement\Analyzer\KeyAnalyzerManager;
use Jose\Experimental\Signature\SLHDSASHA2128s;
use Jose\Experimental\Signature\SLHDSASHAKE128s;
use Jose\Tests\Bundle\JoseFramework\WebTestCase;
use ParagonIE\PQCrypto\Compat;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\Config\FileLocator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\PhpFileLoader;
use function class_exists;
use function in_array;
use function spl_autoload_register;

/**
 * @internal
 */
final class SLHDSAAlgorithmsTest extends WebTestCase
{
    #[Test]
    public function theAlgorithmsAreRegisteredOnlyWithTheOptionalBackend(): void
    {
        static::ensureKernelShutdown();
        $factory = static::createClient()->getContainer()->get(AlgorithmManagerFactory::class);
        foreach ([
            'SLH-DSA-SHA2-128s' => SLHDSASHA2128s::class,
            'SLH-DSA-SHAKE-128s' => SLHDSASHAKE128s::class,
        ] as $name => $class) {
            static::assertSame($class::isSupported(), in_array($name, $factory->aliases(), true));
            if ($class::isSupported()) {
                static::assertInstanceOf($class, $factory->create([$name])->get($name));
            }
        }
    }

    #[Test]
    public function theKeyAnalyzerRecognizesSlhDsa(): void
    {
        static::ensureKernelShutdown();
        $analyzer = static::createClient()->getContainer()->get(KeyAnalyzerManager::class);
        $key = new JWK([
            'kty' => 'AKP',
            'alg' => 'SLH-DSA-SHA2-128s',
            'kid' => 'key-1',
            'use' => 'sig',
            'pub' => 'AA',
        ]);
        $messages = array_map(static fn ($message): string => $message->getMessage(), $analyzer->analyze($key)->all());
        static::assertContains('The SLH-DSA "pub" parameter must decode to 32 bytes.', $messages);
    }

    #[Test]
    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function anOlderCompatibilityPackageDoesNotEnableSlhDsa(): void
    {
        $legacyCompat = new class() {};
        class_alias($legacyCompat::class, Compat::class);
        static::assertFalse(SLHDSASHA2128s::isSupported());
        static::assertFalse(SLHDSASHAKE128s::isSupported());
        $this->expectException(MissingDependencyException::class);
        new SLHDSASHAKE128s();
    }

    #[Test]
    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function theContainerCompilesWithoutTheOptionalBackend(): void
    {
        foreach (ClassLoader::getRegisteredLoaders() as $loader) {
            // An optimized Composer class map can still load Compat without its PSR-4 prefix.
            $loader->unregister();
            spl_autoload_register(static function (string $class) use ($loader): void {
                if ($class !== Compat::class) {
                    $loader->loadClass($class);
                }
            });
        }
        static::assertFalse(class_exists(Compat::class));
        static::assertFalse(SLHDSASHA2128s::isSupported());
        $container = new ContainerBuilder();
        $loader = new PhpFileLoader($container, new FileLocator(__DIR__ . '/../../../../src/Bundle/Resources/config/Algorithms'));
        $loader->load('signature_experimental.php');
        static::assertFalse($container->hasDefinition(SLHDSASHA2128s::class));
        static::assertFalse($container->hasDefinition(SLHDSASHAKE128s::class));
        $container->compile(true);
        $this->expectException(MissingDependencyException::class);
        new SLHDSASHA2128s();
    }
}
