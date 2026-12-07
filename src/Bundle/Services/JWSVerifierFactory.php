<?php

declare(strict_types=1);

namespace Jose\Bundle\JoseFramework\Services;

use Jose\Component\Core\AlgorithmManagerFactory;
use Jose\Component\Signature\JWSVerifier;
use Jose\Component\Signature\JWSVerifierInterface;
use Psr\EventDispatcher\EventDispatcherInterface;

final readonly class JWSVerifierFactory
{
    public function __construct(
        private AlgorithmManagerFactory $algorithmManagerFactory,
        private EventDispatcherInterface $eventDispatcher
    ) {
    }

    /**
     * Creates a JWS verifier using the given algorithm aliases. The verifier dispatches an event for each verification.
     *
     * @param string[] $algorithms
     */
    public function create(array $algorithms): JWSVerifierInterface
    {
        $algorithmManager = $this->algorithmManagerFactory->create($algorithms);

        return new EventDispatchingJWSVerifier(new JWSVerifier($algorithmManager), $this->eventDispatcher);
    }
}
