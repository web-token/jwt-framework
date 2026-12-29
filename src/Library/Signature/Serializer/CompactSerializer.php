<?php

declare(strict_types=1);

namespace Jose\Component\Signature\Serializer;

use Jose\Component\Core\Exception\InvalidSerializationException;
use Jose\Component\Core\Exception\LogicException;
use Jose\Component\Core\Exception\UnrecognizedSerializationException;
use Jose\Component\Core\Util\Base64UrlSafe;
use Jose\Component\Core\Util\BoundedJsonDecoder;
use Jose\Component\Signature\JWS;
use Jose\Component\Signature\Signature;
use Override;
use SensitiveParameter;
use Throwable;
use function count;
use function is_array;
use function preg_match;
use function sprintf;

final readonly class CompactSerializer extends Serializer
{
    public const string NAME = 'jws_compact';

    #[Override]
    public function displayName(): string
    {
        return 'JWS Compact';
    }

    #[Override]
    public function name(): string
    {
        return self::NAME;
    }

    #[Override]
    public function serialize(JWS $jws, ?int $signatureIndex = null): string
    {
        $signatureIndex ??= 0;
        $signature = $jws->getSignature($signatureIndex);
        if (count($signature->getHeader()) !== 0) {
            throw new LogicException(
                'The signature contains unprotected header parameters and cannot be converted into compact JSON.'
            );
        }
        $isEmptyPayload = $jws->getEncodedPayload() === null || $jws->getEncodedPayload() === '';
        if (! $isEmptyPayload && ! $this->isPayloadEncoded($signature->getProtectedHeader())) {
            if (preg_match('/^[\x{20}-\x{2d}|\x{2f}-\x{7e}]*$/u', $jws->getPayload() ?? '') !== 1) {
                throw new LogicException('Unable to convert the JWS with non-encoded payload.');
            }
        }

        return sprintf(
            '%s.%s.%s',
            $signature->getEncodedProtectedHeader(),
            $jws->getEncodedPayload(),
            Base64UrlSafe::encodeUnpadded($signature->getSignature())
        );
    }

    /**
     * The split is bounded to four segments: a valid compact JWS has exactly three, so a fourth one is enough to
     * detect and reject any longer input. Without that bound, a delimiter-heavy string would be expanded into one
     * array entry per delimiter before the segment count is checked, which costs about twenty-five times the size
     * of the input in memory.
     *
     * A protected header that holds too many JSON values or is nested too deeply is rejected with the message of the
     * JSON decoder, which names the bound; any other failure is an unsupported input.
     */
    #[Override]
    public function unserialize(#[SensitiveParameter] string $input): JWS
    {
        $parts = explode('.', $input, 4);
        if (count($parts) !== 3) {
            throw new UnrecognizedSerializationException('Unsupported input');
        }

        $decoder = new BoundedJsonDecoder();
        try {
            $encodedProtectedHeader = $parts[0];
            $protectedHeader = $decoder->decode(Base64UrlSafe::decodeNoPadding($parts[0]));
            if (! is_array($protectedHeader)) {
                throw new InvalidSerializationException('Bad protected header.');
            }
            $hasPayload = $parts[1] !== '';
            if (! $hasPayload) {
                $payload = null;
                $encodedPayload = null;
            } else {
                $encodedPayload = $parts[1];
                $payload = $this->isPayloadEncoded($protectedHeader) ? Base64UrlSafe::decodeNoPadding(
                    $encodedPayload
                ) : $encodedPayload;
            }
            $signature = Base64UrlSafe::decodeNoPadding($parts[2]);

            return new JWS($payload, $encodedPayload, ! $hasPayload, [
                new Signature($signature, $protectedHeader, $encodedProtectedHeader, []),
            ]);
        } catch (Throwable $throwable) {
            if (preg_match('/^[A-Za-z0-9_-]*\z/', $parts[0]) !== 1) {
                throw new UnrecognizedSerializationException('Unsupported input', $throwable->getCode(), $throwable);
            }
            throw new InvalidSerializationException(
                $decoder->hasExceededMaxValues() || $decoder->hasExceededMaxDepth()
                    ? $throwable->getMessage()
                    : 'Unsupported input',
                $throwable->getCode(),
                $throwable
            );
        }
    }
}
