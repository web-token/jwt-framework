<?php

declare(strict_types=1);

namespace Jose\Bundle\JoseFramework\Services;

use Jose\Component\Core\AlgorithmManagerFactory;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\JWSBuilderInterface;
use Psr\EventDispatcher\EventDispatcherInterface;

final readonly class JWSBuilderFactory
{
    public function __construct(
        private AlgorithmManagerFactory $signatureAlgorithmManagerFactory,
        private EventDispatcherInterface $eventDispatcher
    ) {
    }

    /**
     * Creates a JWS builder using the given algorithm aliases. The builder dispatches an event for each token it builds
     * or fails to build.
     *
     * @param string[] $algorithms
     */
    public function create(array $algorithms): JWSBuilderInterface
    {
        $algorithmManager = $this->signatureAlgorithmManagerFactory->create($algorithms);

        return new EventDispatchingJWSBuilder(new JWSBuilder($algorithmManager), $this->eventDispatcher);
    }
}
