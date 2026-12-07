<?php

declare(strict_types=1);

namespace Jose\Component\Encryption;

use Jose\Component\Core\AlgorithmManagerFactory;
use Jose\Component\Encryption\Util\EncryptionAlgorithmManagers;

class JWEDecrypterFactory
{
    public function __construct(
        private readonly AlgorithmManagerFactory $algorithmManagerFactory,
    ) {
    }

    /**
     * @param string[] $encryptionAlgorithms
     */
    public function create(array $encryptionAlgorithms): JWEDecrypter
    {
        $managers = EncryptionAlgorithmManagers::split(
            $this->algorithmManagerFactory->create($encryptionAlgorithms),
            JWEDecrypter::class
        );

        return new JWEDecrypter($managers->keyEncryption, $managers->contentEncryption);
    }
}
