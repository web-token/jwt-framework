<?php

declare(strict_types=1);

namespace Jose\Bundle\JoseFramework\Services;

use Jose\Component\Encryption\Serializer\JWESerializerManagerFactory;
use Jose\Component\NestedToken\NestedTokenBuilder;
use Jose\Component\NestedToken\NestedTokenBuilderInterface;
use Jose\Component\Signature\Serializer\JWSSerializerManagerFactory;
use Psr\EventDispatcher\EventDispatcherInterface;

final readonly class NestedTokenBuilderFactory
{
    public function __construct(
        private JWEBuilderFactory $jweBuilderFactory,
        private JWESerializerManagerFactory $jweSerializerManagerFactory,
        private JWSBuilderFactory $jwsBuilderFactory,
        private JWSSerializerManagerFactory $jwsSerializerManagerFactory,
        private EventDispatcherInterface $eventDispatcher
    ) {
    }

    /**
     * Creates a nested token builder. The builder and the builders it is made of dispatch an event for each token.
     *
     * @param string[] $jwe_serializers
     * @param string[] $encryptionAlgorithms
     * @param string[] $jws_serializers
     * @param string[] $signatureAlgorithms
     */
    public function create(
        array $jwe_serializers,
        array $encryptionAlgorithms,
        array $jws_serializers,
        array $signatureAlgorithms
    ): NestedTokenBuilderInterface {
        $jweBuilder = $this->jweBuilderFactory->create($encryptionAlgorithms);
        $jweSerializerManager = $this->jweSerializerManagerFactory->create($jwe_serializers);
        $jwsBuilder = $this->jwsBuilderFactory->create($signatureAlgorithms);
        $jwsSerializerManager = $this->jwsSerializerManagerFactory->create($jws_serializers);

        return new EventDispatchingNestedTokenBuilder(
            new NestedTokenBuilder($jweBuilder, $jweSerializerManager, $jwsBuilder, $jwsSerializerManager),
            $this->eventDispatcher
        );
    }
}
