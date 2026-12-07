<?php

declare(strict_types=1);

namespace Jose\Bundle\JoseFramework\Services;

use Jose\Bundle\JoseFramework\Event\JWSVerificationFailureEvent;
use Jose\Bundle\JoseFramework\Event\JWSVerificationSuccessEvent;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\Core\JWKSet;
use Jose\Component\Signature\JWS;
use Jose\Component\Signature\JWSVerifierInterface;
use Jose\Component\Signature\VerificationResult;
use Override;
use Psr\EventDispatcher\EventDispatcherInterface;
use Throwable;

/**
 * Dispatches an event whenever a signature is verified, without extending the verifier it decorates.
 */
final readonly class EventDispatchingJWSVerifier implements JWSVerifierInterface
{
    public function __construct(
        private JWSVerifierInterface $verifier,
        private EventDispatcherInterface $eventDispatcher
    ) {
    }

    #[Override]
    public function getSignatureAlgorithmManager(): AlgorithmManager
    {
        return $this->verifier->getSignatureAlgorithmManager();
    }

    /**
     * @param (callable(Throwable): void)|null $onError
     */
    #[Override]
    public function verify(
        JWS $jws,
        JWK|JWKSet $keys,
        int $signatureIndex,
        ?string $detachedPayload = null,
        ?callable $onError = null
    ): VerificationResult {
        $result = $this->verifier->verify($jws, $keys, $signatureIndex, $detachedPayload, $onError);
        $jwkset = $keys instanceof JWK ? new JWKSet([$keys]) : $keys;
        $jwk = $result->getKey();
        if ($jwk !== null) {
            $this->eventDispatcher->dispatch(
                new JWSVerificationSuccessEvent($jws, $jwkset, $signatureIndex, $detachedPayload, $jwk)
            );
        } else {
            $this->eventDispatcher->dispatch(new JWSVerificationFailureEvent($jws, $jwkset, $detachedPayload));
        }

        return $result;
    }

    #[Override]
    public function verifyWithKey(JWS $jws, JWK $jwk, int $signature, ?string $detachedPayload = null): bool
    {
        return $this->verify($jws, $jwk, $signature, $detachedPayload)
            ->isVerified();
    }
}
