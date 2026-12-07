<?php

declare(strict_types=1);

namespace Jose\Component\NestedToken;

use Jose\Component\Core\Exception\InvalidArgumentException;
use Jose\Component\Core\Exception\InvalidHeaderParameterException;
use Jose\Component\Core\Exception\InvalidPayloadException;
use Jose\Component\Core\JWKSet;
use Jose\Component\Core\Util\InheritanceChecker;
use Jose\Component\Encryption\JWE;
use Jose\Component\Encryption\JWELoaderInterface;
use Jose\Component\Signature\JWS;
use Jose\Component\Signature\JWSLoaderInterface;
use Jose\Component\Signature\LoadingResult;
use function is_string;

/**
 * @final The class will be final in 5.0.0: implement NestedTokenLoaderInterface and decorate the service instead of
 * extending it.
 */
class NestedTokenLoader implements NestedTokenLoaderInterface
{
    /**
     * A JWE carries a nested token when its "cty" header parameter is "JWT". Its authentication tag covers its protected
     * header only, so a "cty" in the shared unprotected header or in the header of a recipient can be added to a token
     * without any key. The third argument sets what happens to a token marked that way: true loads it, false, the
     * default, refuses it before its payload is read.
     */
    public function __construct(
        private readonly JWELoaderInterface $jweLoader,
        private readonly JWSLoaderInterface $jwsLoader,
        private readonly bool $allowUnprotectedContentType = false
    ) {
        InheritanceChecker::warnIfExtended(static::class, self::class, NestedTokenLoaderInterface::class);
    }

    /**
     * This method will try to load, decrypt and verify the token. In case of failure, an exception is thrown, otherwise
     * returns the JWS.
     */
    public function load(string $token, JWKSet $encryptionKeySet, JWKSet $signatureKeySet): JWS
    {
        return $this->loadAndVerify($token, $encryptionKeySet, $signatureKeySet)
            ->getJws();
    }

    /**
     * This method will try to load, decrypt and verify the token. In case of failure, an exception is thrown, otherwise
     * the JWS, the index of the verified signature and the key that verified it are carried by the returned result.
     */
    public function loadAndVerify(string $token, JWKSet $encryptionKeySet, JWKSet $signatureKeySet): LoadingResult
    {
        $jweResult = $this->jweLoader->loadAndDecrypt($token, $encryptionKeySet);
        $jwe = $jweResult->getJwe();
        $this->checkContentTypeHeader($jwe, $jweResult->getRecipientIndex());
        $payload = $jwe->getPayload();
        if ($payload === null) {
            throw new InvalidPayloadException('The token has no payload.');
        }
        return $this->jwsLoader->loadAndVerify($payload, $signatureKeySet);
    }

    private function checkContentTypeHeader(JWE $jwe, int $recipient): void
    {
        $cty = match (true) {
            $jwe->hasSharedProtectedHeaderParameter('cty') => $jwe->getSharedProtectedHeaderParameter('cty'),
            $jwe->hasSharedHeaderParameter('cty') => $jwe->getSharedHeaderParameter('cty'),
            $jwe->getRecipient($recipient)
                ->hasHeaderParameter('cty') => $jwe->getRecipient($recipient)
                ->getHeaderParameter('cty'),
            default => throw new InvalidArgumentException('The token is not a nested token.'),
        };
        if (! is_string($cty)) {
            throw new InvalidHeaderParameterException('Invalid "cty" header parameter.');
        }

        if (strcasecmp($cty, 'jwt') !== 0) {
            throw new InvalidArgumentException('The token is not a nested token.');
        }

        if (! $this->allowUnprotectedContentType && ! $jwe->hasSharedProtectedHeaderParameter('cty')) {
            throw new InvalidHeaderParameterException('The "cty" header parameter must be in the protected header.');
        }
    }
}
