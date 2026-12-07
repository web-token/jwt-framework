<?php

declare(strict_types=1);

namespace Jose\Tests\Bundle\JoseFramework\Functional;

use Jose\Bundle\JoseFramework\Helper\ConfigurationHelper;
use Jose\Bundle\JoseFramework\Services\NestedTokenLoaderFactory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use ReflectionMethod;

/**
 * The arguments the bundle read with func_get_arg() in 4.x are declared: the media types accepted for the "typ" header
 * parameter by the configuration helper, and the policy for a "cty" header parameter outside the protected header by
 * the nested token loader factory, which refuses such a token unless told otherwise.
 *
 * @internal
 */
final class DeclaredArgumentsTest extends TestCase
{
    /**
     * @param class-string $class
     */
    #[Test]
    #[DataProvider('declaredArguments')]
    public function theArgumentIsDeclared(
        string $class,
        string $method,
        int $position,
        string $name,
        string $type,
        mixed $default
    ): void {
        $parameters = (new ReflectionMethod($class, $method))->getParameters();

        static::assertArrayHasKey($position, $parameters);
        $parameter = $parameters[$position];
        static::assertSame(
            [$name, $type, true, $default],
            [
                $parameter->getName(),
                (string) $parameter->getType(),
                $parameter->isDefaultValueAvailable(),
                $parameter->isDefaultValueAvailable() ? $parameter->getDefaultValue() : null,
            ]
        );
    }

    /**
     * @return iterable<string, array{class-string, string, int, string, string, mixed}>
     */
    public static function declaredArguments(): iterable
    {
        yield 'accepted "typ" values of a header checker' => [
            ConfigurationHelper::class,
            'addHeaderChecker',
            5,
            'types',
            'array',
            [],
        ];
        yield 'unprotected "cty" policy of a nested token loader' => [
            NestedTokenLoaderFactory::class,
            'create',
            6,
            'allowUnprotectedContentType',
            'bool',
            false,
        ];
    }
}
