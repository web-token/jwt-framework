<?php

declare(strict_types=1);

namespace Jose\Tests\Bundle\JoseFramework\TestBundle\Service;

use Jose\Component\NestedToken\NestedTokenBuilderInterface;
use Jose\Component\NestedToken\NestedTokenLoaderInterface;

/**
 * Receives the nested token services of the configuration through the autowiring aliases registered by the bundle for
 * their interfaces. The container cannot be compiled unless those aliases refer to the services.
 */
final readonly class NestedTokenServiceConsumer
{
    public function __construct(
        private NestedTokenLoaderInterface $nestedTokenLoader1NestedTokenLoader,
        private NestedTokenBuilderInterface $nestedTokenBuilder1NestedTokenBuilder
    ) {
    }

    public function getLoader(): NestedTokenLoaderInterface
    {
        return $this->nestedTokenLoader1NestedTokenLoader;
    }

    public function getBuilder(): NestedTokenBuilderInterface
    {
        return $this->nestedTokenBuilder1NestedTokenBuilder;
    }
}
