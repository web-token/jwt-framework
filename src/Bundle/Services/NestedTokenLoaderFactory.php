<?php

declare(strict_types=1);

namespace Jose\Bundle\JoseFramework\Services;

use Jose\Component\NestedToken\NestedTokenLoader;
use Jose\Component\NestedToken\NestedTokenLoaderInterface;
use Psr\EventDispatcher\EventDispatcherInterface;
use function func_get_arg;
use function func_num_args;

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
     * A seventh argument sets what the loader does with a token whose "cty" header parameter is outside the protected
     * header, and is passed to the loader. It is read with func_num_args()/func_get_arg(6) until 5.0.0.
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
        array $jwsHeaderCheckers
    ): NestedTokenLoaderInterface {
        $jweLoader = $this->jweLoaderFactory->create($jweSerializers, $encryptionAlgorithms, $jweHeaderCheckers);
        $jwsLoader = $this->jwsLoaderFactory->create($jwsSerializers, $signatureAlgorithms, $jwsHeaderCheckers);

        return new EventDispatchingNestedTokenLoader(
            new NestedTokenLoader($jweLoader, $jwsLoader, func_num_args() > 6 ? func_get_arg(6) : null),
            $this->eventDispatcher
        );
    }
}
