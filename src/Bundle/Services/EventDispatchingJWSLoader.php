<?php

declare(strict_types=1);

namespace Jose\Bundle\JoseFramework\Services;

use Jose\Bundle\JoseFramework\Event\JWSLoadingFailureEvent;
use Jose\Bundle\JoseFramework\Event\JWSLoadingSuccessEvent;
use Jose\Component\Checker\HeaderCheckerManagerInterface;
use Jose\Component\Core\JWK;
use Jose\Component\Core\JWKSet;
use Jose\Component\Signature\JWSLoaderInterface;
use Jose\Component\Signature\JWSVerifierInterface;
use Jose\Component\Signature\LoadingResult;
use Jose\Component\Signature\Serializer\JWSSerializerManager;
use Override;
use Psr\EventDispatcher\EventDispatcherInterface;
use SensitiveParameter;
use Throwable;

/**
 * Dispatches an event whenever a JWS is loaded, without extending the loader it decorates.
 */
final readonly class EventDispatchingJWSLoader implements JWSLoaderInterface
{
    public function __construct(
        private JWSLoaderInterface $loader,
        private EventDispatcherInterface $eventDispatcher
    ) {
    }

    #[Override]
    public function getJwsVerifier(): JWSVerifierInterface
    {
        return $this->loader->getJwsVerifier();
    }

    #[Override]
    public function getHeaderCheckerManager(): ?HeaderCheckerManagerInterface
    {
        return $this->loader->getHeaderCheckerManager();
    }

    #[Override]
    public function getSerializerManager(): JWSSerializerManager
    {
        return $this->loader->getSerializerManager();
    }

    #[Override]
    public function loadAndVerify(
        #[SensitiveParameter]
        string $token,
        JWK|JWKSet $keys,
        ?string $payload = null
    ): LoadingResult {
        $keyset = $keys instanceof JWK ? new JWKSet([$keys]) : $keys;
        try {
            $result = $this->loader->loadAndVerify($token, $keys, $payload);
            $this->eventDispatcher->dispatch(
                new JWSLoadingSuccessEvent($token, $result->getJws(), $keyset, $result->getSignatureIndex())
            );

            return $result;
        } catch (Throwable $throwable) {
            $this->eventDispatcher->dispatch(new JWSLoadingFailureEvent($token, $keyset, $throwable));

            throw $throwable;
        }
    }
}
