<?php

declare(strict_types=1);

namespace Jose\Component\Core\Util;

use Jose\Component\Core\Exception\InvalidSerializationException;
use function array_key_exists;
use function is_array;
use function is_string;
use function sprintf;

/**
 * Type checks for the members of a decoded JSON serialization, so that a member of the wrong type is reported as an
 * InvalidSerializationException instead of a TypeError (or a PHP warning) raised further down.
 *
 * @internal
 */
final class SerializationFields
{
    /**
     * Returns the string member $key of $data, or null when it is absent or null.
     *
     * @param array<mixed> $data
     */
    public static function string(array $data, string $key): ?string
    {
        if (! array_key_exists($key, $data) || $data[$key] === null) {
            return null;
        }
        if (! is_string($data[$key])) {
            throw new InvalidSerializationException(sprintf('The member "%s" must be a string.', $key));
        }

        return $data[$key];
    }

    /**
     * Returns the string member $key of $data, which must be present.
     *
     * @param array<mixed> $data
     */
    public static function requiredString(array $data, string $key): string
    {
        return self::string($data, $key) ?? throw new InvalidSerializationException(
            sprintf('The member "%s" is missing.', $key)
        );
    }

    /**
     * Returns the array member $key of $data, or [] when it is absent or null.
     *
     * @param array<mixed> $data
     * @return array<mixed>
     */
    public static function array(array $data, string $key): array
    {
        if (! array_key_exists($key, $data) || $data[$key] === null) {
            return [];
        }
        if (! is_array($data[$key])) {
            throw new InvalidSerializationException(sprintf('The member "%s" must be a JSON object or array.', $key));
        }

        return $data[$key];
    }
}
