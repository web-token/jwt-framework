<?php

declare(strict_types=1);

namespace Jose\Bundle\JoseFramework\Services;

use Jose\Bundle\JoseFramework\Event\JWEBuiltFailureEvent;
use Jose\Bundle\JoseFramework\Event\JWEBuiltSuccessEvent;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Encryption\JWE;
use Jose\Component\Encryption\JWEBuilder as BaseJWEBuilder;
use Jose\Component\Encryption\Util\EncryptionAlgorithmManagers;
use Override;
use Psr\EventDispatcher\EventDispatcherInterface;
use Throwable;

/**
 * @deprecated since 4.3.0, use EventDispatchingJWEBuilder instead. The class extends a service of
 * the library that will be final in 5.0.0.
 */
final class JWEBuilder extends BaseJWEBuilder
{
    public function __construct(
        AlgorithmManager $algorithmManager,
        private readonly EventDispatcherInterface $eventDispatcher
    ) {
        $managers = EncryptionAlgorithmManagers::split($algorithmManager, self::class);
        parent::__construct($managers->keyEncryption, $managers->contentEncryption);
    }

    #[Override]
    public function build(): JWE
    {
        try {
            $jwe = parent::build();
            $this->eventDispatcher->dispatch(new JWEBuiltSuccessEvent($jwe));

            return $jwe;
        } catch (Throwable $throwable) {
            $this->eventDispatcher->dispatch(new JWEBuiltFailureEvent(
                $this->payload,
                $this->getRecipientsAsArray(),
                $this->sharedProtectedHeader,
                $this->sharedHeader,
                $this->aad,
                $throwable
            ));

            throw $throwable;
        }
    }
}
