<?php

declare(strict_types=1);

namespace Jose\Bundle\JoseFramework\Services;

use Jose\Component\Encryption\Serializer\JWESerializerManagerFactory;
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
     * From 5.0.0, the method returns a NestedTokenBuilderInterface, implemented by EventDispatchingNestedTokenBuilder,
     * which does not extend the class returned today: type the result with the interface.
     */
    public function create(
        array $jwe_serializers,
        array $encryptionAlgorithms,
        array $jws_serializers,
        array $signatureAlgorithms
    ): NestedTokenBuilder {
        $jweBuilder = $this->jweBuilderFactory->create($encryptionAlgorithms);
        $jweSerializerManager = $this->jweSerializerManagerFactory->create($jwe_serializers);
        $jwsBuilder = $this->jwsBuilderFactory->create($signatureAlgorithms);
        $jwsSerializerManager = $this->jwsSerializerManagerFactory->create($jws_serializers);

        return new NestedTokenBuilder(
            $jweBuilder,
            $jweSerializerManager,
            $jwsBuilder,
            $jwsSerializerManager,
            $this->eventDispatcher
        );
    }
}
