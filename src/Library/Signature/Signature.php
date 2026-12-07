<?php

declare(strict_types=1);

namespace Jose\Component\Signature;

use Jose\Component\Core\Exception\InvalidArgumentException;
use Jose\Component\Core\Exception\InvalidHeaderParameterException;
use function array_key_exists;
use function sprintf;

/**
 * One signature of a JWS, with the two headers it was computed with.
 *
 * The protected header of a signature is defined by its encoded form: that string is what the signature covers, and
 * it is the only proof that the parameters it carries were protected. A signature without an encoded protected header
 * therefore has no protected header at all, and a decoded protected header given without its encoded form is refused,
 * so that getProtectedHeader() never advertises parameters no signature protects. Signature is final and readonly.
 */
final readonly class Signature
{
    /**
     * @param array<string, mixed> $protectedHeader        The decoded protected header; it must be empty when
     *                                                     $encodedProtectedHeader is null
     * @param string|null          $encodedProtectedHeader The Base64Url encoded protected header the signature covers,
     *                                                     or null when the signature has no protected header
     * @param array<string, mixed> $header                 The unprotected header
     *
     * @throws InvalidArgumentException if a protected header is given without its encoded form
     */
    public function __construct(
        private string $signature,
        private array $protectedHeader,
        private ?string $encodedProtectedHeader,
        private array $header
    ) {
        if ($encodedProtectedHeader === null && $protectedHeader !== []) {
            throw new InvalidArgumentException(
                'A protected header cannot be given without its encoded form: a signature that does not cover an encoded protected header has no protected header.'
            );
        }
    }

    /**
     * The protected header associated with the signature.
     *
     * @return array<string, mixed>
     */
    public function getProtectedHeader(): array
    {
        return $this->protectedHeader;
    }

    /**
     * The unprotected header associated with the signature.
     *
     * @return array<string, mixed>
     */
    public function getHeader(): array
    {
        return $this->header;
    }

    /**
     * The protected header associated with the signature.
     */
    public function getEncodedProtectedHeader(): ?string
    {
        return $this->encodedProtectedHeader;
    }

    /**
     * Returns the value of the protected header of the specified key.
     *
     * @param string $key The key
     *
     * @return mixed|null Header value
     */
    public function getProtectedHeaderParameter(string $key)
    {
        if ($this->hasProtectedHeaderParameter($key)) {
            return $this->getProtectedHeader()[$key];
        }

        throw new InvalidHeaderParameterException(sprintf('The protected header "%s" does not exist', $key));
    }

    /**
     * Returns true if the protected header has the given parameter.
     *
     * @param string $key The key
     */
    public function hasProtectedHeaderParameter(string $key): bool
    {
        return array_key_exists($key, $this->getProtectedHeader());
    }

    /**
     * Returns the value of the unprotected header of the specified key.
     *
     * @param string $key The key
     *
     * @return mixed|null Header value
     */
    public function getHeaderParameter(string $key)
    {
        if (array_key_exists($key, $this->header)) {
            return $this->header[$key];
        }

        throw new InvalidHeaderParameterException(sprintf('The header "%s" does not exist', $key));
    }

    /**
     * Returns true if the unprotected header has the given parameter.
     *
     * @param string $key The key
     */
    public function hasHeaderParameter(string $key): bool
    {
        return array_key_exists($key, $this->header);
    }

    /**
     * Returns the value of the signature.
     */
    public function getSignature(): string
    {
        return $this->signature;
    }
}
