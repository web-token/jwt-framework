<?php

declare(strict_types=1);

namespace Jose\Bundle\JoseFramework\DependencyInjection\Source;

use Symfony\Component\DependencyInjection\ContainerBuilder;
use function sprintf;

/**
 * Registers the autowiring aliases of a service the bundle creates from the configuration.
 *
 * The service is aliased with the interface it implements and with the class it extends. From 5.0.0 the service only
 * implements the interface, so the aliases of the class are deprecated: the alias of the argument name and, when the
 * name of the configuration differs from it, the alias of the target name.
 *
 * @internal
 */
final readonly class ServiceAutowiringAliases
{
    /**
     * @param class-string $class
     * @param class-string $interface
     */
    public static function register(
        ContainerBuilder $container,
        string $serviceId,
        string $class,
        string $interface,
        string $name
    ): void {
        $message = sprintf(
            'The "%%alias_id%%" autowiring alias is deprecated and will be removed in 5.0.0, where the service is no longer a "%s". Type the argument with "%s" instead.',
            $class,
            $interface
        );
        $container->registerAliasForArgument($serviceId, $class, $name)
            ->setDeprecated('web-token/jwt-framework', '4.4.0', $message);
        $target = '.' . $class . ' $' . $name;
        if ($container->hasAlias($target)) {
            $container->getAlias($target)
                ->setDeprecated('web-token/jwt-framework', '4.4.0', $message);
        }
        $container->registerAliasForArgument($serviceId, $interface, $name);
    }
}
