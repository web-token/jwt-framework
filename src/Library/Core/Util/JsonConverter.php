<?php

declare(strict_types=1);

namespace Jose\Component\Core\Util;

use Jose\Component\Core\Exception\InvalidArgumentException;
use Jose\Component\Core\Exception\JsonBoundExceededException;
use JsonException;
use SensitiveParameter;
use Throwable;
use function sprintf;
use const JSON_ERROR_DEPTH;
use const JSON_THROW_ON_ERROR;
use const JSON_UNESCAPED_SLASHES;
use const JSON_UNESCAPED_UNICODE;

final readonly class JsonConverter
{
    public static function encode(mixed $payload): string
    {
        try {
            return json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        } catch (Throwable $throwable) {
            throw new InvalidArgumentException('Invalid content.', $throwable->getCode(), $throwable);
        }
    }

    /**
     * Decodes a JSON document. A document of more than BoundedJsonDecoder::MAX_VALUES values is refused, unless
     * $unbounded is true.
     *
     * The message of an exception names the error of json_decode(), whose exception is chained as a copy: the
     * arguments recorded in its trace include the document. The code is that of the JSON error.
     *
     * @param bool $unbounded true decodes a document of any number of values
     *
     * @throws JsonBoundExceededException if the document is nested too deeply, or if it holds too many values and
     *                                    $unbounded is false
     * @throws InvalidArgumentException if the document is not valid JSON
     */
    public static function decode(#[SensitiveParameter] string $payload, bool $unbounded = false): mixed
    {
        BoundedJsonDecoder::checkDocument($payload, $unbounded, __METHOD__);
        try {
            return json_decode($payload, true, 512, JSON_THROW_ON_ERROR);
        } catch (Throwable $throwable) {
            $previous = new JsonException($throwable->getMessage(), $throwable->getCode());
            if ($throwable->getCode() === JSON_ERROR_DEPTH) {
                throw new JsonBoundExceededException(
                    'The JSON document is nested too deeply.',
                    $throwable->getCode(),
                    $previous
                );
            }
            throw new InvalidArgumentException(
                sprintf('The JSON document is not valid: %s.', $throwable->getMessage()),
                $throwable->getCode(),
                $previous
            );
        }
    }
}
