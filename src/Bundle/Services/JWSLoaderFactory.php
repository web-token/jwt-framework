<?php

declare(strict_types=1);

namespace Jose\Bundle\JoseFramework\Services;

use Jose\Component\Signature\JWSLoader;
use Jose\Component\Signature\JWSLoaderInterface;
use Jose\Component\Signature\Serializer\JWSSerializerManagerFactory;
use Psr\EventDispatcher\EventDispatcherInterface;

final readonly class JWSLoaderFactory
{
    public function __construct(
        private JWSSerializerManagerFactory $jwsSerializerManagerFactory,
        private JWSVerifierFactory $jwsVerifierFactory,
        private HeaderCheckerManagerFactory $headerCheckerManagerFactory,
        private EventDispatcherInterface $eventDispatcher
    ) {
    }

    /**
     * Creates a JWS loader using the given serializer aliases, signature algorithm aliases and (optionally) the header
     * checker aliases. The loader, its verifier and its header checker manager dispatch an event for each token.
     *
     * The maximum number of signatures is passed to the loader.
     *
     * @param string[] $serializers
     * @param string[] $algorithms
     * @param string[] $headerCheckers
     */
    public function create(
        array $serializers,
        array $algorithms,
        array $headerCheckers = [],
        int $maxSignatures = JWSLoader::DEFAULT_MAX_SIGNATURES
    ): JWSLoaderInterface {
        $serializerManager = $this->jwsSerializerManagerFactory->create($serializers);
        $jwsVerifier = $this->jwsVerifierFactory->create($algorithms);
        $headerCheckerManager = $this->headerCheckerManagerFactory->create($headerCheckers);

        return new EventDispatchingJWSLoader(
            new JWSLoader($serializerManager, $jwsVerifier, $headerCheckerManager, $maxSignatures),
            $this->eventDispatcher
        );
    }
}
