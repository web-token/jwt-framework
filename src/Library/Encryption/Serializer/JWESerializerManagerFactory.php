<?php

declare(strict_types=1);

namespace Jose\Component\Encryption\Serializer;

use Jose\Component\Core\Exception\UnsupportedSerializerException;
use Jose\Component\Core\Util\AliasedRegistry;

final class JWESerializerManagerFactory
{
    /**
     * @use AliasedRegistry<JWESerializer>
     */
    use AliasedRegistry;

    /**
     * Creates a serializer manager using the given serializer names.
     *
     * @param string[] $names
     */
    public function create(array $names): JWESerializerManager
    {
        return new JWESerializerManager(
            $this->select($names, 'JWE serializer', UnsupportedSerializerException::class)
        );
    }

    /**
     * Adds a serializer to this factory. The serializer is registered under its own name.
     */
    public function add(JWESerializer $serializer): void
    {
        $this->register($serializer->name(), $serializer);
    }
}
