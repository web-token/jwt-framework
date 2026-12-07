<?php

declare(strict_types=1);

namespace Jose\Component\Signature;

use Jose\Component\Core\Exception\InvalidArgumentException;
use Jose\Component\Core\JWT;
use Override;
use function count;

/**
 * A signed token, as returned by the builder or by a serializer.
 *
 * The token is built with all its parts, the signatures included, and nothing can change it afterwards: a token
 * returned by a loader carries signatures that have been verified against its payload, and no other signature can be
 * appended to that list. JWS is final and readonly.
 *
 * @see \Jose\Tests\Component\Signature\JWSTest
 */
final readonly class JWS implements JWT
{
    /**
     * @var list<Signature>
     */
    private array $signatures;

    /**
     * @param array<Signature> $signatures The signatures of the token, in their order; the keys are not kept
     */
    public function __construct(
        private ?string $payload,
        private ?string $encodedPayload = null,
        private bool $isPayloadDetached = false,
        array $signatures = []
    ) {
        $list = [];
        foreach ($signatures as $signature) {
            if (! $signature instanceof Signature) {
                throw new InvalidArgumentException('The signatures must be a list of Signature objects.');
            }
            $list[] = $signature;
        }
        $this->signatures = $list;
    }

    #[Override]
    public function getPayload(): ?string
    {
        return $this->payload;
    }

    /**
     * Returns true if the payload is detached.
     */
    public function isPayloadDetached(): bool
    {
        return $this->isPayloadDetached;
    }

    /**
     * Returns the Base64Url encoded payload. If the payload is detached, this method returns null.
     */
    public function getEncodedPayload(): ?string
    {
        if ($this->isPayloadDetached()) {
            return null;
        }

        return $this->encodedPayload;
    }

    /**
     * Returns the signatures associated with the JWS.
     *
     * @return Signature[]
     */
    public function getSignatures(): array
    {
        return $this->signatures;
    }

    /**
     * Returns the signature at the given index.
     */
    public function getSignature(int $id): Signature
    {
        if (isset($this->signatures[$id])) {
            return $this->signatures[$id];
        }

        throw new InvalidArgumentException('The signature does not exist.');
    }

    /**
     * Returns the number of signature associated with the JWS.
     */
    public function countSignatures(): int
    {
        return count($this->signatures);
    }

    /**
     * This method splits the JWS into a list of JWSs. It is only useful when the JWS contains more than one signature
     * (JSON General Serialization).
     *
     * @return JWS[]
     */
    public function split(): array
    {
        $result = [];
        foreach ($this->signatures as $signature) {
            $result[] = new self($this->payload, $this->encodedPayload, $this->isPayloadDetached, [$signature]);
        }

        return $result;
    }
}
