<?php

declare(strict_types=1);

namespace Jose\Bundle\JoseFramework\Services;

use Jose\Component\Core\AlgorithmManagerFactory;
use Psr\EventDispatcher\EventDispatcherInterface;

final readonly class JWSBuilderFactory
{
    public function __construct(
        private AlgorithmManagerFactory $signatureAlgorithmManagerFactory,
        private EventDispatcherInterface $eventDispatcher
    ) {
    }

    /**
     * This method creates a JWSBuilder using the given algorithm aliases.
     *
     * From 5.0.0, the method returns a JWSBuilderInterface, implemented by EventDispatchingJWSBuilder, which does not
     * extend the class returned today: type the result with the interface.
     *
     * @param string[] $algorithms
     */
    public function create(array $algorithms): JWSBuilder
    {
        $algorithmManager = $this->signatureAlgorithmManagerFactory->create($algorithms);

        return new JWSBuilder($algorithmManager, $this->eventDispatcher);
    }
}
