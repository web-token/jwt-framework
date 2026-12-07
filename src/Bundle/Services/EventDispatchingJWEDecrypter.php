<?php

declare(strict_types=1);

namespace Jose\Bundle\JoseFramework\Services;

use Jose\Bundle\JoseFramework\Event\JWEDecryptionFailureEvent;
use Jose\Bundle\JoseFramework\Event\JWEDecryptionSuccessEvent;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\Core\JWKSet;
use Jose\Component\Encryption\DecryptionResult;
use Jose\Component\Encryption\JWE;
use Jose\Component\Encryption\JWEDecrypterInterface;
use Override;
use Psr\EventDispatcher\EventDispatcherInterface;
use Throwable;

/**
 * Dispatches an event whenever a recipient is decrypted, without extending the decrypter it decorates.
 */
final readonly class EventDispatchingJWEDecrypter implements JWEDecrypterInterface
{
    public function __construct(
        private JWEDecrypterInterface $decrypter,
        private EventDispatcherInterface $eventDispatcher
    ) {
    }

    #[Override]
    public function getKeyEncryptionAlgorithmManager(): AlgorithmManager
    {
        return $this->decrypter->getKeyEncryptionAlgorithmManager();
    }

    #[Override]
    public function getContentEncryptionAlgorithmManager(): AlgorithmManager
    {
        return $this->decrypter->getContentEncryptionAlgorithmManager();
    }

    /**
     * A JWE that already has a payload is reported as decrypted without any key being used. There is nothing to
     * report in that case, hence no event at all.
     *
     * @param (callable(Throwable): void)|null $onError
     */
    #[Override]
    public function decrypt(
        JWE $jwe,
        JWK|JWKSet $keys,
        int $recipientIndex,
        ?JWK $senderKey = null,
        ?callable $onError = null
    ): DecryptionResult {
        $result = $this->decrypter->decrypt($jwe, $keys, $recipientIndex, $senderKey, $onError);
        $jwkset = $keys instanceof JWK ? new JWKSet([$keys]) : $keys;
        $jwk = $result->getKey();
        if ($jwk !== null) {
            $this->eventDispatcher->dispatch(
                new JWEDecryptionSuccessEvent($result->getJwe(), $jwkset, $jwk, $recipientIndex)
            );
        } elseif (! $result->isDecrypted()) {
            $this->eventDispatcher->dispatch(new JWEDecryptionFailureEvent($jwe, $jwkset));
        }

        return $result;
    }
}
