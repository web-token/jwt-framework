<?php

declare(strict_types=1);

namespace Jose\Bundle\JoseFramework\Services;

use Jose\Component\Core\AlgorithmManagerFactory;
use Psr\EventDispatcher\EventDispatcherInterface;

final readonly class JWEDecrypterFactory
{
    public function __construct(
        private AlgorithmManagerFactory $algorithmManagerFactory,
        private EventDispatcherInterface $eventDispatcher
    ) {
    }

    /**
     * From 5.0.0, the method returns a JWEDecrypterInterface, implemented by EventDispatchingJWEDecrypter, which does
     * not extend the class returned today: type the result with the interface.
     */
    public function create(array $encryptionAlgorithms): JWEDecrypter
    {
        $algorithmManager = $this->algorithmManagerFactory->create($encryptionAlgorithms);

        return new JWEDecrypter($algorithmManager, $this->eventDispatcher);
    }
}
