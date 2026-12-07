<?php

declare(strict_types=1);

namespace Jose\Bundle\JoseFramework\Services;

use Jose\Component\NestedToken\NestedTokenLoader;
use Jose\Component\NestedToken\NestedTokenLoaderInterface;
use Psr\EventDispatcher\EventDispatcherInterface;

final readonly class NestedTokenLoaderFactory
{
    public function __construct(
        private JWELoaderFactory $jweLoaderFactory,
        private JWSLoaderFactory $jwsLoaderFactory,
        private EventDispatcherInterface $eventDispatcher
    ) {
    }

    /**
     * Creates a nested token loader. The loader and the loaders it is made of dispatch an event for each token.
     *
     * The last argument sets what the loader does with a token whose "cty" header parameter is outside the protected
     * header, and is passed to the loader: true loads it, false, the default, refuses it.
     *
     * @param string[] $jweSerializers
     * @param string[] $encryptionAlgorithms
     * @param string[] $jweHeaderCheckers
     * @param string[] $jwsSerializers
     * @param string[] $signatureAlgorithms
     * @param string[] $jwsHeaderCheckers
     */
    public function create(
        array $jweSerializers,
        array $encryptionAlgorithms,
        array $jweHeaderCheckers,
        array $jwsSerializers,
        array $signatureAlgorithms,
        array $jwsHeaderCheckers,
        bool $allowUnprotectedContentType = false
    ): NestedTokenLoaderInterface {
        $jweLoader = $this->jweLoaderFactory->create($jweSerializers, $encryptionAlgorithms, $jweHeaderCheckers);
        $jwsLoader = $this->jwsLoaderFactory->create($jwsSerializers, $signatureAlgorithms, $jwsHeaderCheckers);

        return new EventDispatchingNestedTokenLoader(
            new NestedTokenLoader($jweLoader, $jwsLoader, $allowUnprotectedContentType),
            $this->eventDispatcher
        );
    }
}
