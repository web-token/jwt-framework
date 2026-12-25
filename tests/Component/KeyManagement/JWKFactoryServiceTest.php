<?php

declare(strict_types=1);

namespace Jose\Tests\Component\KeyManagement;

use Jose\Component\Core\JWK;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\KeyManagement\JWKFactoryInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use ReflectionClass;
use ReflectionMethod;
use function method_exists;
use function restore_error_handler;
use function set_error_handler;
use const E_USER_DEPRECATED;

/**
 * The key factory is a service: it can be injected through its interface, decorated and unit tested. The static
 * methods it used to expose are removed.
 *
 * @internal
 */
final class JWKFactoryServiceTest extends TestCase
{
    #[Test]
    public function theFactoryImplementsItsInterface(): void
    {
        static::assertInstanceOf(JWKFactoryInterface::class, new JWKFactory());
    }

    #[Test]
    public function usingTheServiceIsNotDeprecated(): void
    {
        $key = null;
        $deprecations = $this->collectDeprecations(static function () use (&$key): void {
            $key = (new JWKFactory())->fromSecret('This is a very secured secret!!!!');
        });

        static::assertSame([], $deprecations);
        static::assertInstanceOf(JWK::class, $key);
        static::assertSame('oct', $key->get('kty'));
    }

    /**
     * An implementation written against the interface of 4.4 still implements the interface: it keeps the signature
     * of fromJsonObject() it had in 4.4.
     */
    #[Test]
    public function theInterfaceKeepsTheSignatureOfFromJsonObjectItHadIn44(): void
    {
        $parameters = (new ReflectionMethod(JWKFactoryInterface::class, 'fromJsonObject'))->getParameters();

        static::assertCount(1, $parameters);
        static::assertSame('value', $parameters[0]->getName());
        static::assertSame('string', (string) $parameters[0]->getType());
    }

    #[Test]
    public function theFactoryTakesTheBoundOfTheJsonDocumentAsASecondParameter(): void
    {
        $parameters = (new ReflectionMethod(JWKFactory::class, 'fromJsonObject'))->getParameters();

        static::assertCount(2, $parameters);
        static::assertSame('unbounded', $parameters[1]->getName());
        static::assertSame('bool', (string) $parameters[1]->getType());
        static::assertFalse($parameters[1]->getDefaultValue());
    }

    #[Test]
    public function theFactoryIsFinalAndReadonly(): void
    {
        $class = new ReflectionClass(JWKFactory::class);

        static::assertTrue($class->isFinal());
        static::assertTrue($class->isReadOnly());
    }

    #[Test]
    #[DataProvider('removedStaticMethods')]
    public function theStaticMethodsAreGone(string $method): void
    {
        static::assertFalse(method_exists(JWKFactory::class, $method));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function removedStaticMethods(): iterable
    {
        foreach ([
            'createRSAKey',
            'createECKey',
            'createOctKey',
            'createOKPKey',
            'createNoneKey',
            'createFromJsonObject',
            'createFromValues',
            'createFromSecret',
            'createFromCertificateFile',
            'createFromKeySet',
            'createFromPKCS12CertificateFile',
            'createFromCertificate',
            'createFromX509Resource',
            'createFromKeyFile',
            'createFromKey',
            'createFromX5C',
        ] as $method) {
            yield $method => [$method];
        }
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
