<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Signature;

use Jose\Component\Core\Exception\InvalidSerializationException;
use Jose\Component\Signature\Serializer\JSONFlattenedSerializer;
use Jose\Component\Signature\Serializer\JSONGeneralSerializer;
use Jose\Component\Signature\Serializer\JWSSerializer;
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
     * RFC 7515, section 7.2.1: the protected member is the base64url encoding of a JSON object. One that decodes to
     * a JSON scalar is refused like any other bad protected header, by both JSON serializers.
     */
    #[Test]
    #[DataProvider('protectedHeadersThatAreNotObjects')]
    public function aProtectedHeaderThatDecodesToAJsonScalarIsRejected(JWSSerializer $serializer, string $input): void
    {
        $this->expectException(InvalidSerializationException::class);
        $this->expectExceptionMessage('Bad protected header.');

        $serializer->unserialize($input);
    }

    /**
     * @return array<string, array{JWSSerializer, string}>
     */
    public static function protectedHeadersThatAreNotObjects(): array
    {
        $inputs = [];
        foreach ([
            'number' => 'MQ',
            'string' => 'InMi',
            'null' => 'bnVsbA',
            'true' => 'dHJ1ZQ',
        ] as $type => $protected) {
            $inputs['flattened, ' . $type] = [
                new JSONFlattenedSerializer(),
                '{"payload":"e30","protected":"' . $protected . '","signature":"AA"}',
            ];
            $inputs['general, ' . $type] = [
                new JSONGeneralSerializer(),
                '{"payload":"e30","signatures":[{"protected":"' . $protected . '","signature":"AA"}]}',
            ];
        }

        return $inputs;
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
