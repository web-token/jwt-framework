<?php

declare(strict_types=1);

namespace Jose\Bundle\JoseFramework\Services;

use Jose\Component\Core\AlgorithmManagerFactory;
use Jose\Component\Encryption\JWEDecrypter;
use Jose\Component\Encryption\JWEDecrypterInterface;
use Jose\Component\Encryption\Util\EncryptionAlgorithmManagers;
use Psr\EventDispatcher\EventDispatcherInterface;

final readonly class JWEDecrypterFactory
{
    public function __construct(
        private AlgorithmManagerFactory $algorithmManagerFactory,
        private EventDispatcherInterface $eventDispatcher
    ) {
    }

    /**
     * Creates a JWE decrypter using the given algorithm aliases. The decrypter dispatches an event for each decryption.
     *
     * @param string[] $encryptionAlgorithms
     */
    public function create(array $encryptionAlgorithms): JWEDecrypterInterface
    {
        $managers = EncryptionAlgorithmManagers::split(
            $this->algorithmManagerFactory->create($encryptionAlgorithms),
            JWEDecrypter::class
        );

        return new EventDispatchingJWEDecrypter(
            new JWEDecrypter($managers->keyEncryption, $managers->contentEncryption),
            $this->eventDispatcher
        );
    }
}
