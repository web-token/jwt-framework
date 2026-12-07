<?php

declare(strict_types=1);

namespace Jose\Component\Encryption;

use Jose\Component\Core\AlgorithmManagerFactory;
use Jose\Component\Encryption\Util\EncryptionAlgorithmManagers;

class JWEBuilderFactory
{
    public function __construct(
        private readonly AlgorithmManagerFactory $algorithmManagerFactory,
    ) {
    }

    /**
     * @param string[] $encryptionAlgorithms
     */
    public function create(array $encryptionAlgorithms): JWEBuilder
    {
        $managers = EncryptionAlgorithmManagers::split(
            $this->algorithmManagerFactory->create($encryptionAlgorithms),
            JWEBuilder::class
        );

        return new JWEBuilder($managers->keyEncryption, $managers->contentEncryption);
    }
}
