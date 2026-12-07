<?php

declare(strict_types=1);

namespace Jose\Bundle\JoseFramework\Services;

use Jose\Bundle\JoseFramework\Event\NestedTokenLoadingFailureEvent;
use Jose\Bundle\JoseFramework\Event\NestedTokenLoadingSuccessEvent;
use Jose\Component\Core\JWKSet;
use Jose\Component\NestedToken\NestedTokenLoaderInterface;
use Jose\Component\Signature\JWS;
use Jose\Component\Signature\LoadingResult;
use Override;
use Psr\EventDispatcher\EventDispatcherInterface;
use Throwable;

/**
 * Dispatches an event whenever a nested token is loaded, without extending the loader it decorates.
 */
final readonly class EventDispatchingNestedTokenLoader implements NestedTokenLoaderInterface
{
    public function __construct(
        private NestedTokenLoaderInterface $loader,
        private EventDispatcherInterface $eventDispatcher
    ) {
    }

    #[Override]
    public function loadAndVerify(string $token, JWKSet $encryptionKeySet, JWKSet $signatureKeySet): LoadingResult
    {
        try {
            $result = $this->loader->loadAndVerify($token, $encryptionKeySet, $signatureKeySet);
            $this->eventDispatcher->dispatch(new NestedTokenLoadingSuccessEvent(
                $token,
                $result->getJws(),
                $signatureKeySet,
                $encryptionKeySet,
                $result->getSignatureIndex()
            ));

            return $result;
        } catch (Throwable $throwable) {
            $this->eventDispatcher->dispatch(new NestedTokenLoadingFailureEvent(
                $token,
                $signatureKeySet,
                $encryptionKeySet,
                $throwable
            ));

            throw $throwable;
        }
    }

    #[Override]
    public function load(string $token, JWKSet $encryptionKeySet, JWKSet $signatureKeySet): JWS
    {
        return $this->loadAndVerify($token, $encryptionKeySet, $signatureKeySet)
            ->getJws();
    }
}
