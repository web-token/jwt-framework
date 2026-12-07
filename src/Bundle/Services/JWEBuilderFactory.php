<?php

declare(strict_types=1);

namespace Jose\Bundle\JoseFramework\Services;

use Jose\Component\Core\AlgorithmManagerFactory;
use Jose\Component\Encryption\JWEBuilder;
use Jose\Component\Encryption\JWEBuilderInterface;
use Psr\EventDispatcher\EventDispatcherInterface;

final readonly class JWEBuilderFactory
{
    public function __construct(
        private AlgorithmManagerFactory $algorithmManagerFactory,
        private EventDispatcherInterface $eventDispatcher
    ) {
    }

    /**
     * Creates a JWE builder using the given algorithm aliases. The builder dispatches an event for each token it builds
     * or fails to build.
     *
     * @param string[] $encryptionAlgorithms
     */
    public function create(array $encryptionAlgorithms): JWEBuilderInterface
    {
        $algorithmManager = $this->algorithmManagerFactory->create($encryptionAlgorithms);

        return new EventDispatchingJWEBuilder(new JWEBuilder($algorithmManager), $this->eventDispatcher);
    }
}
