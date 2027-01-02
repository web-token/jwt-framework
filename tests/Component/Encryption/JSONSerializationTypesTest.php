<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Encryption;

use Jose\Component\Core\Exception\InvalidSerializationException;
use Jose\Component\Encryption\Serializer\JSONFlattenedSerializer;
use Jose\Component\Encryption\Serializer\JSONGeneralSerializer;
use Jose\Component\Encryption\Serializer\JWESerializer;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function sprintf;

/**
 * A member of the wrong JSON type is an invalid serialization, not a TypeError or a PHP warning.
 *
 * @internal
 */
final class JSONSerializationTypesTest extends TestCase
{
    private const string BASE = '"protected":"e30","iv":"AAAA","ciphertext":"AAAA","tag":"AAAA"';

    #[Test]
    #[DataProvider('flattenedMembers')]
    public function theFlattenedSerializerRejectsMembersOfTheWrongType(string $members): void
    {
        $this->expectException(InvalidSerializationException::class);

        (new JSONFlattenedSerializer())->unserialize(sprintf('{%s}', $members));
    }

    #[Test]
    #[DataProvider('generalMembers')]
    public function theGeneralSerializerRejectsMembersOfTheWrongType(string $members): void
    {
        $this->expectException(InvalidSerializationException::class);

        (new JSONGeneralSerializer())->unserialize(sprintf('{%s}', $members));
    }

    /**
     * RFC 7516, section 7.2.1: the protected member is the base64url encoding of a JSON object. One that decodes to
     * a JSON scalar is refused like any other bad protected header, by both JSON serializers.
     */
    #[Test]
    #[DataProvider('protectedHeadersThatAreNotObjects')]
    public function aProtectedHeaderThatDecodesToAJsonScalarIsRejected(JWESerializer $serializer, string $input): void
    {
        $this->expectException(InvalidSerializationException::class);
        $this->expectExceptionMessage('Bad protected header.');

        $serializer->unserialize($input);
    }

    /**
     * @return array<string, array{JWESerializer, string}>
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
            $members = '"protected":"' . $protected . '","iv":"AAAA","ciphertext":"AAAA","tag":"AAAA"';
            $inputs['flattened, ' . $type] = [new JSONFlattenedSerializer(), '{' . $members . '}'];
            $inputs['general, ' . $type] = [new JSONGeneralSerializer(), '{' . $members . ',"recipients":[{}]}'];
        }

        return $inputs;
    }

    /**
     * @return array<string, array{string}>
     */
    public static function flattenedMembers(): array
    {
        return [
            'ciphertext is a number' => ['"protected":"e30","iv":"AAAA","ciphertext":1,"tag":"AAAA"'],
            'iv is missing' => ['"protected":"e30","ciphertext":"AAAA","tag":"AAAA"'],
            'tag is missing' => ['"protected":"e30","iv":"AAAA","ciphertext":"AAAA"'],
            'tag is an array' => ['"protected":"e30","iv":"AAAA","ciphertext":"AAAA","tag":[]'],
            'protected is an array' => ['"protected":[],"iv":"AAAA","ciphertext":"AAAA","tag":"AAAA"'],
            'aad is an array' => [self::BASE . ',"aad":[]'],
            'encrypted_key is a number' => [self::BASE . ',"encrypted_key":1'],
            'header is a number' => [self::BASE . ',"header":1'],
            'unprotected is a string' => [self::BASE . ',"unprotected":"x"'],
        ];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function generalMembers(): array
    {
        return [
            'recipients is a string' => [self::BASE . ',"recipients":"x"'],
            'recipients is a number' => [self::BASE . ',"recipients":1'],
            'a recipient is null' => [self::BASE . ',"recipients":[null]'],
            'a recipient is a string' => [self::BASE . ',"recipients":["x"]'],
            'encrypted_key is an array' => [self::BASE . ',"recipients":[{"encrypted_key":[]}]'],
            'recipient header is a number' => [self::BASE . ',"recipients":[{"header":1}]'],
            'iv is missing' => ['"protected":"e30","ciphertext":"AAAA","tag":"AAAA","recipients":[{}]'],
            'unprotected is a number' => [self::BASE . ',"unprotected":1,"recipients":[{}]'],
            'aad is an object' => [self::BASE . ',"aad":{"a":1},"recipients":[{}]'],
        ];
    }
}
