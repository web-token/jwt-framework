<?php

declare(strict_types=1);

namespace Jose\Component\Signature\Serializer;

use Jose\Component\Core\Exception\UnsupportedSerializerException;
use Jose\Component\Core\Util\AliasedRegistry;

final class JWSSerializerManagerFactory
{
    /**
     * @use AliasedRegistry<JWSSerializer>
     */
    use AliasedRegistry;

    /**
     * Creates a serializer manager using the given serializer names.
     *
     * @param string[] $names
     */
    public function create(array $names): JWSSerializerManager
    {
        return new JWSSerializerManager(
            $this->select($names, 'JWS serializer', UnsupportedSerializerException::class)
        );
    }

    /**
     * Adds a serializer to this factory. The serializer is registered under its own name.
     */
    public function add(JWSSerializer $serializer): void
    {
        $this->register($serializer->name(), $serializer);
    }
}
