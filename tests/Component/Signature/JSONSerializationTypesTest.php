<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Signature;

use Jose\Component\Core\Exception\InvalidSerializationException;
use Jose\Component\Signature\Serializer\JSONFlattenedSerializer;
use Jose\Component\Signature\Serializer\JSONGeneralSerializer;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * A member of the wrong JSON type is an invalid serialization, not a TypeError or a PHP warning.
 *
 * @internal
 */
final class JSONSerializationTypesTest extends TestCase
{
    #[Test]
    #[DataProvider('flattenedInputs')]
    public function theFlattenedSerializerRejectsMembersOfTheWrongType(string $input): void
    {
        $this->expectException(InvalidSerializationException::class);

        (new JSONFlattenedSerializer())->unserialize($input);
    }

    #[Test]
    #[DataProvider('generalInputs')]
    public function theGeneralSerializerRejectsMembersOfTheWrongType(string $input): void
    {
        $this->expectException(InvalidSerializationException::class);

        (new JSONGeneralSerializer())->unserialize($input);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function flattenedInputs(): array
    {
        return [
            'signature is an array' => ['{"payload":"e30","protected":"e30","signature":["AA"]}'],
            'signature is a number' => ['{"payload":"e30","protected":"e30","signature":1}'],
            'protected is an array' => ['{"payload":"e30","protected":[],"signature":"AA"}'],
            'protected is an object' => ['{"payload":"e30","protected":{"alg":"HS256"},"signature":"AA"}'],
            'payload is an array' => ['{"payload":[],"protected":"e30","signature":"AA"}'],
            'header is a string' => ['{"payload":"e30","protected":"e30","header":"x","signature":"AA"}'],
        ];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function generalInputs(): array
    {
        return [
            'signatures is true' => ['{"payload":"e30","signatures":true}'],
            'signatures is a number' => ['{"payload":"e30","signatures":1}'],
            'signatures is a string' => ['{"payload":"e30","signatures":"AAAA"}'],
            'a signature is not an object' => ['{"payload":"e30","signatures":[1]}'],
            'payload is an array' => ['{"payload":[],"signatures":[{"protected":"e30","signature":"AA"}]}'],
            'signature is an array' => ['{"payload":"e30","signatures":[{"protected":"e30","signature":["AA"]}]}'],
            'protected is an array' => ['{"payload":"e30","signatures":[{"protected":[],"signature":"AA"}]}'],
            'header is a string' => ['{"payload":"e30","signatures":[{"protected":"e30","header":"","signature":"AA"}]}'],
        ];
    }
}
