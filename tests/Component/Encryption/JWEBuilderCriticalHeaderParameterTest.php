<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Encryption;

use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\Exception\LogicException;
use Jose\Component\Core\JWK;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A256GCM;
use Jose\Component\Encryption\Algorithm\KeyEncryption\A256KW;
use Jose\Component\Encryption\JWEBuilder;
use Jose\Experimental\KeyEncryption\Chacha20Poly1305;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * @internal
 */
final class JWEBuilderCriticalHeaderParameterTest extends TestCase
{
    /**
     * @param array<string, mixed> $protectedHeader
     * @param array<string, mixed> $sharedHeader
     * @param list<array<string, mixed>> $recipientHeaders
     */
    #[DataProvider('forbiddenLists')]
    #[Test]
    public function aForbiddenListOfCriticalHeaderParametersIsNotEncrypted(
        array $protectedHeader,
        array $sharedHeader,
        array $recipientHeaders,
        string $message
    ): void {
        $builder = self::builder($protectedHeader, $sharedHeader, $recipientHeaders);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage($message);

        $builder->build();
    }

    /**
     * @return iterable<string, array{array<string, mixed>, array<string, mixed>, list<array<string, mixed>>, string}>
     */
    public static function forbiddenLists(): iterable
    {
        $notAList = 'The protected header parameter "crit" must be a list of header parameters.';
        $missing = 'The protected header parameter "crit" contains header parameters that are not in the header: foo.';
        $unprotected = 'The header parameter "crit" must be protected.';

        yield 'a string' => [self::header('exp'), [], [[]], $notAList];
        yield 'an object' => [self::header([
            'name' => 'exp',
        ]), [], [[]], $notAList];
        yield 'an empty list' => [
            self::header([]),
            [],
            [[]],
            'The protected header parameter "crit" must not be an empty list.',
        ];
        yield 'an extension listed twice' => [
            self::header(['exp', 'exp']),
            [],
            [[]],
            'The protected header parameter "crit" must not contain duplicated header parameters.',
        ];
        yield 'a missing extension' => [self::header(['exp', 'foo']), [], [[]], $missing];
        yield 'an extension missing for the second recipient' => [
            self::header(['exp', 'foo']),
            [],
            [
                [
                    'foo' => 'bar',
                ],
                [],
            ],
            $missing,
        ];
        yield 'a list in the shared header' => [
            [
                'alg' => 'A256KW',
                'enc' => 'A256GCM',
                'exp' => 1,
            ],
            [
                'crit' => ['exp'],
            ],
            [[]],
            $unprotected,
        ];
        yield 'a list in the header of a recipient' => [
            [
                'alg' => 'A256KW',
                'enc' => 'A256GCM',
                'exp' => 1,
            ],
            [],
            [
                [],
                [
                    'crit' => ['exp'],
                ],
            ],
            $unprotected,
        ];
        $specified = ['alg', 'jku', 'jwk', 'kid', 'x5u', 'x5c', 'x5t', 'x5t#S256', 'typ', 'cty', 'crit'];
        $specifiedForEncryption = ['enc', 'zip', 'epk', 'apu', 'apv', 'iv', 'tag', 'p2s', 'p2c'];
        foreach ([...$specified, ...$specifiedForEncryption] as $name) {
            yield 'the header parameter ' . $name => [
                [
                    $name => 'value',
                    ...self::header(['exp', $name]),
                ],
                [],
                [[]],
                'The protected header parameter "crit" must only list extensions, but it contains header parameters defined by the specification: ' . $name . '.',
            ];
        }
    }

    /**
     * @param array<string, mixed> $protectedHeader
     * @param array<string, mixed> $sharedHeader
     * @param list<array<string, mixed>> $recipientHeaders
     */
    #[DataProvider('allowedHeaders')]
    #[Test]
    public function anAllowedHeaderIsStillEncrypted(
        array $protectedHeader,
        array $sharedHeader,
        array $recipientHeaders
    ): void {
        $jwe = self::builder($protectedHeader, $sharedHeader, $recipientHeaders)->build();

        static::assertSame($protectedHeader, $jwe->getSharedProtectedHeader());
        static::assertSame($sharedHeader, $jwe->getSharedHeader());
        foreach ($recipientHeaders as $index => $recipientHeader) {
            static::assertSame($recipientHeader, $jwe->getRecipient($index)->getHeader());
        }
    }

    /**
     * @return iterable<string, array{array<string, mixed>, array<string, mixed>, list<array<string, mixed>>}>
     */
    public static function allowedHeaders(): iterable
    {
        yield 'no list' => [
            [
                'alg' => 'A256KW',
                'enc' => 'A256GCM',
            ],
            [],
            [[]],
        ];
        yield 'one extension' => [self::header(['exp']), [], [[]]];
        yield 'an extension in the shared header' => [
            self::header(['exp', 'foo']),
            [
                'foo' => 'bar',
            ],
            [[], []],
        ];
        yield 'an extension in the header of every recipient' => [
            self::header(['exp', 'foo']),
            [],
            [
                [
                    'foo' => 'bar',
                ],
                [
                    'foo' => null,
                ],
            ],
        ];
    }

    #[DataProvider('numbersOfRecipients')]
    #[Test]
    public function aHeaderParameterAddedByTheKeyEncryptionAlgorithmMayBeCritical(int $recipients): void
    {
        $jwe = self::builder([
            'alg' => 'chacha20-poly1305',
            'enc' => 'A256GCM',
            'crit' => ['nonce'],
        ], [], array_fill(0, $recipients, []))->build();

        $header = [...$jwe->getSharedProtectedHeader(), ...$jwe->getRecipient($recipients - 1)->getHeader()];
        static::assertArrayHasKey('nonce', $header);
    }

    /**
     * @return iterable<string, array{int}>
     */
    public static function numbersOfRecipients(): iterable
    {
        yield 'one recipient' => [1];
        yield 'two recipients' => [2];
    }

    /**
     * @return array<string, mixed>
     */
    private static function header(mixed $crit): array
    {
        return [
            'alg' => 'A256KW',
            'enc' => 'A256GCM',
            'exp' => 1,
            'crit' => $crit,
        ];
    }

    /**
     * @param array<string, mixed> $protectedHeader
     * @param array<string, mixed> $sharedHeader
     * @param list<array<string, mixed>> $recipientHeaders
     */
    private static function builder(array $protectedHeader, array $sharedHeader, array $recipientHeaders): JWEBuilder
    {
        $builder = (new JWEBuilder(
            new AlgorithmManager([new A256KW(), new Chacha20Poly1305()]),
            new AlgorithmManager([new A256GCM()])
        ))
            ->withPayload('{}')
            ->withSharedProtectedHeader($protectedHeader)
            ->withSharedHeader($sharedHeader);
        foreach ($recipientHeaders as $recipientHeader) {
            $builder = $builder->addRecipient(new JWK([
                'kty' => 'oct',
                'k' => 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8',
            ]), $recipientHeader);
        }

        return $builder;
    }
}
