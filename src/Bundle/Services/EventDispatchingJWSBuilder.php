<?php

declare(strict_types=1);

namespace Jose\Bundle\JoseFramework\Services;

use Jose\Bundle\JoseFramework\Event\JWSBuiltFailureEvent;
use Jose\Bundle\JoseFramework\Event\JWSBuiltSuccessEvent;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\Core\Util\Base64UrlSafe;
use Jose\Component\Signature\Algorithm\MacAlgorithm;
use Jose\Component\Signature\Algorithm\SignatureAlgorithm;
use Jose\Component\Signature\JWS;
use Jose\Component\Signature\JWSBuilderInterface;
use Override;
use Psr\EventDispatcher\EventDispatcherInterface;
use Throwable;
use function array_key_exists;
use function is_string;

/**
 * Dispatches an event whenever a JWS is built, without extending the builder it decorates.
 *
 * The decorator keeps the arguments it is given so that the failure event can be populated: the state of the decorated
 * builder is private and a decorator cannot read it. Each signature it reports carries, as in 4.4, the signature
 * algorithm that the "alg" header parameter names in the algorithm manager of the decorated builder, and goes without
 * it when that manager cannot give one, which only a builder of another implementation can let through.
 */
final readonly class EventDispatchingJWSBuilder implements JWSBuilderInterface
{
    /**
     * @param array<array{
     *     signature_algorithm?: MacAlgorithm|SignatureAlgorithm,
     *     signature_key: JWK,
     *     protected_header: array<string, mixed>,
     *     header: array<string, mixed>
     * }> $signatures
     */
    public function __construct(
        private JWSBuilderInterface $builder,
        private EventDispatcherInterface $eventDispatcher,
        private ?string $payload = null,
        private array $signatures = [],
        private bool $isPayloadDetached = false,
        private ?bool $isPayloadEncoded = null
    ) {
    }

    #[Override]
    public function getSignatureAlgorithmManager(): AlgorithmManager
    {
        return $this->builder->getSignatureAlgorithmManager();
    }

    #[Override]
    public function withPayload(string $payload, bool $isPayloadDetached = false): self
    {
        return new self(
            $this->builder->withPayload($payload, $isPayloadDetached),
            $this->eventDispatcher,
            $payload,
            $this->signatures,
            $isPayloadDetached,
            $this->isPayloadEncoded
        );
    }

    #[Override]
    public function withEncodedPayload(string $payload, bool $isPayloadDetached = false): self
    {
        return new self(
            $this->builder->withEncodedPayload($payload, $isPayloadDetached),
            $this->eventDispatcher,
            Base64UrlSafe::decodeNoPadding($payload),
            $this->signatures,
            $isPayloadDetached,
            $this->isPayloadEncoded
        );
    }

    #[Override]
    public function addSignature(JWK $signatureKey, array $protectedHeader, array $header = []): self
    {
        $builder = $this->builder->addSignature($signatureKey, $protectedHeader, $header);
        $signature = [
            'signature_key' => $signatureKey,
            'protected_header' => $protectedHeader,
            'header' => $header,
        ];
        $algorithm = self::findSignatureAlgorithm($builder->getSignatureAlgorithmManager(), [
            ...$header,
            ...$protectedHeader,
        ]);
        if ($algorithm !== null) {
            $signature = [
                'signature_algorithm' => $algorithm,
            ] + $signature;
        }

        return new self(
            $builder,
            $this->eventDispatcher,
            $this->payload,
            [...$this->signatures, $signature],
            $this->isPayloadDetached,
            $this->isPayloadEncoded ?? (! array_key_exists('b64', $protectedHeader) || $protectedHeader['b64'] === true)
        );
    }

    #[Override]
    public function build(): JWS
    {
        try {
            $jws = $this->builder->build();
            $this->eventDispatcher->dispatch(new JWSBuiltSuccessEvent($jws));

            return $jws;
        } catch (Throwable $throwable) {
            $this->eventDispatcher->dispatch(new JWSBuiltFailureEvent(
                $this->payload,
                $this->signatures,
                $this->isPayloadDetached,
                $this->isPayloadEncoded,
                $throwable
            ));

            throw $throwable;
        }
    }

    /**
     * Returns the signature algorithm that the "alg" parameter of the complete header names, the protected header
     * taking precedence over the unprotected one as in the builder, or null when the manager cannot give one.
     *
     * @param array<string, mixed> $completeHeader
     */
    private static function findSignatureAlgorithm(
        AlgorithmManager $algorithmManager,
        array $completeHeader
    ): MacAlgorithm|SignatureAlgorithm|null {
        $alg = $completeHeader['alg'] ?? null;
        if (! is_string($alg) || ! $algorithmManager->has($alg)) {
            return null;
        }
        $algorithm = $algorithmManager->get($alg);

        return $algorithm instanceof MacAlgorithm || $algorithm instanceof SignatureAlgorithm ? $algorithm : null;
    }
}
