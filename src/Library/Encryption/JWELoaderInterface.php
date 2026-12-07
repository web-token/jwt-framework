<?php

declare(strict_types=1);

namespace Jose\Component\Encryption;

use Jose\Component\Checker\HeaderCheckerManagerInterface;
use Jose\Component\Core\JWK;
use Jose\Component\Core\JWKSet;
use Jose\Component\Encryption\Serializer\JWESerializerManager;

/**
 * Loads a serialized JWE, checks its header and decrypts it.
 *
 * The interface is implemented by JWELoader and by every object that decorates it. Decoration is the supported way of
 * plugging behaviour into the loader: JWELoader is annotated as final and will be final in 5.0.0.
 */
interface JWELoaderInterface
{
    /**
     * Returns the decrypter associated to the loader.
     */
    public function getJweDecrypter(): JWEDecrypterInterface;

    /**
     * Returns the header checker manager associated to the loader, if any.
     */
    public function getHeaderCheckerManager(): ?HeaderCheckerManagerInterface;

    /**
     * Returns the serializer manager associated to the loader.
     */
    public function getSerializerManager(): JWESerializerManager;

    /**
     * Loads and decrypts the token using the given key or key set. The decrypted JWE, the index of the decrypted
     * recipient and the key that decrypted it are carried by the returned result, otherwise an exception is thrown.
     *
     * @param JWK|JWKSet $keys The recipient will be decrypted using that key or the keys in that key set
     */
    public function loadAndDecrypt(string $token, JWK|JWKSet $keys): LoadingResult;
}
