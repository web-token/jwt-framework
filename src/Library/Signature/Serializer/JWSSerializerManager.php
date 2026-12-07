<?php

declare(strict_types=1);

namespace Jose\Component\Signature\Serializer;

use InvalidArgumentException;
use Jose\Component\Core\Exception\InvalidSerializationException;
use Jose\Component\Core\Exception\JsonBoundExceededException;
use Jose\Component\Core\Exception\UnrecognizedSerializationException;
use Jose\Component\Core\Exception\UnsupportedSerializerException;
use Jose\Component\Signature\JWS;
use SensitiveParameter;
use Throwable;
use function sprintf;

/**
 * The set of serializers is fixed at construction time: a manager shared as a service cannot be silently extended by
 * one of its consumers.
 */
final readonly class JWSSerializerManager
{
    /**
     * @var JWSSerializer[]
     */
    private array $serializers;

    /**
     * @param JWSSerializer[] $serializers
     */
    public function __construct(iterable $serializers)
    {
        $indexedSerializers = [];
        foreach ($serializers as $serializer) {
            $indexedSerializers[$serializer->name()] = $serializer;
        }
        $this->serializers = $indexedSerializers;
    }

    /**
     * @return string[]
     */
    public function list(): array
    {
        return array_keys($this->serializers);
    }

    /**
     * Converts a JWS into a string.
     */
    public function serialize(string $name, JWS $jws, ?int $signatureIndex = null): string
    {
        if (! isset($this->serializers[$name])) {
            throw new UnsupportedSerializerException(sprintf('Unsupported serializer "%s".', $name));
        }

        return $this->serializers[$name]->serialize($jws, $signatureIndex);
    }

    /**
     * Loads data and return a JWS object.
     *
     * When no serializer is able to convert the input, the exception of one of them is chained as the previous
     * exception, as unserializeToken() chains it.
     *
     * @param string $input A string that represents a JWS
     */
    public function unserialize(#[SensitiveParameter] string $input): JWS
    {
        return $this->unserializeToken($input)
            ->getJws();
    }

    /**
     * Loads data and returns the JWS object it represents, together with the name of the serializer that was able to
     * convert it.
     *
     * When no serializer is able to convert the input, the exception of one of them is chained as the previous
     * exception, so that the actual reason of the failure remains available to the caller. Only the serializer of the
     * format of the input decodes it far enough to reach a bound of the JSON decoder, and a serializer rejects an input
     * of another serialization with an UnrecognizedSerializationException. The manager chains the last exception that
     * goes back to a bound, else the last exception of a serializer that recognized the input, else the exception of
     * the last serializer.
     *
     * @param string $input A string that represents a JWS
     */
    public function unserializeToken(#[SensitiveParameter] string $input): UnserializationResult
    {
        $lastError = null;
        $boundError = null;
        $recognizedError = null;
        foreach ($this->serializers as $serializer) {
            try {
                return new UnserializationResult($serializer->unserialize($input), $serializer->name());
            } catch (InvalidArgumentException $invalidArgumentException) {
                $lastError = $invalidArgumentException;
                if (self::goesBackToAJsonBound($invalidArgumentException)) {
                    $boundError = $invalidArgumentException;
                } elseif (! $invalidArgumentException instanceof UnrecognizedSerializationException) {
                    $recognizedError = $invalidArgumentException;
                }

                continue;
            }
        }

        throw new InvalidSerializationException('Unsupported input.', 0, $boundError ?? $recognizedError ?? $lastError);
    }

    /**
     * Whether the exception, or one of the exceptions it chains, rejects the input for a bound of the JSON decoder.
     */
    private static function goesBackToAJsonBound(?Throwable $throwable): bool
    {
        while ($throwable !== null) {
            if ($throwable instanceof JsonBoundExceededException) {
                return true;
            }
            $throwable = $throwable->getPrevious();
        }

        return false;
    }
}
