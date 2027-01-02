<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Checker;

use Jose\Component\Checker\AlgorithmChecker;
use Jose\Component\Checker\AudienceChecker;
use Jose\Component\Checker\CallableChecker;
use Jose\Component\Checker\HeaderCheckerManager;
use Jose\Component\Checker\InvalidHeaderException;
use Jose\Component\Checker\UnencodedPayloadChecker;
use Jose\Component\Encryption\JWE;
use Jose\Component\Encryption\JWETokenSupport;
use Jose\Component\Encryption\Recipient;
use Jose\Tests\Component\Checker\Stub\Token;
use Jose\Tests\Component\Checker\Stub\TokenSupport;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\DoesNotPerformAssertions;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * @internal
 */
final class CriticalHeaderParameterTest extends TestCase
{
    private const SPECIFICATION_NAMES = [
        'alg',
        'jku',
        'jwk',
        'kid',
        'x5u',
        'x5c',
        'x5t',
        'x5t#S256',
        'typ',
        'cty',
        'crit',
    ];

    private const ENCRYPTION_NAMES = ['enc', 'zip', 'epk', 'apu', 'apv', 'iv', 'tag', 'p2s', 'p2c'];

    /**
     * @param array<string, mixed> $protectedHeader
     */
    #[DataProvider('malformedLists')]
    #[Test]
    public function aMalformedListOfCriticalHeaderParametersIsRefused(array $protectedHeader, string $message): void
    {
        $manager = new HeaderCheckerManager(
            [new AlgorithmChecker(['HS256']), new AudienceChecker('api'), new UnencodedPayloadChecker()],
            [new TokenSupport()]
        );

        try {
            $manager->check(new Token('{}', $protectedHeader, []), 0);
            static::fail('The list of critical header parameters should have been refused.');
        } catch (InvalidHeaderException $exception) {
            static::assertSame($message, $exception->getMessage());
            static::assertSame('crit', $exception->getHeader());
            static::assertSame($protectedHeader['crit'], $exception->getValue());
        }
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string}>
     */
    public static function malformedLists(): iterable
    {
        yield 'empty list' => [
            [
                'alg' => 'HS256',
                'crit' => [],
            ],
            'The header "crit" must not be an empty list.',
        ];
        yield 'header parameter of the specification' => [
            [
                'alg' => 'HS256',
                'crit' => ['alg'],
            ],
            'The header "crit" must only list extensions, but it contains header parameters defined by the specification: alg.',
        ];
        yield 'header parameter of the specification next to an extension' => [
            [
                'alg' => 'HS256',
                'b64' => true,
                'crit' => ['b64', 'alg'],
            ],
            'The header "crit" must only list extensions, but it contains header parameters defined by the specification: alg.',
        ];
        yield 'header parameter of the specification listed twice' => [
            [
                'alg' => 'HS256',
                'crit' => ['alg', 'alg'],
            ],
            'The header "crit" must not contain duplicated header parameters.',
        ];
        yield 'extension listed twice' => [
            [
                'alg' => 'HS256',
                'b64' => true,
                'crit' => ['b64', 'b64'],
            ],
            'The header "crit" must not contain duplicated header parameters.',
        ];
    }

    #[DataProvider('specificationNames')]
    #[Test]
    public function aHeaderParameterOfTheSpecificationIsNeverCritical(string $name): void
    {
        $this->expectException(InvalidHeaderException::class);
        $this->expectExceptionMessage('it contains header parameters defined by the specification: ' . $name . '.');

        self::managerFor($name)->check(new Token('{}', self::headerWithCritical($name), []), 0);
    }

    #[DataProvider('specificationNames')]
    #[DataProvider('encryptionNames')]
    #[Test]
    public function aHeaderParameterOfTheSpecificationIsNeverCriticalInAnEncryptedToken(string $name): void
    {
        $this->expectException(InvalidHeaderException::class);
        $this->expectExceptionMessage('it contains header parameters defined by the specification: ' . $name . '.');

        self::managerFor($name)->check(self::encryptedToken(self::headerWithCritical($name)), 0);
    }

    /**
     * These names mean nothing in a signed token, where an application is free to use them for its own extensions.
     */
    #[DataProvider('encryptionNames')]
    #[DoesNotPerformAssertions]
    #[Test]
    public function aHeaderParameterOfTheEncryptionOnlyMayBeCriticalInAnotherToken(string $name): void
    {
        self::managerFor($name)->check(new Token('{}', self::headerWithCritical($name), []), 0);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function specificationNames(): iterable
    {
        foreach (self::SPECIFICATION_NAMES as $name) {
            yield $name => [$name];
        }
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function encryptionNames(): iterable
    {
        foreach (self::ENCRYPTION_NAMES as $name) {
            yield $name => [$name];
        }
    }

    /**
     * @param array<string, mixed> $protectedHeader
     */
    #[DataProvider('checkedExtensions')]
    #[DoesNotPerformAssertions]
    #[Test]
    public function checkedExtensionsAreStillAccepted(array $protectedHeader): void
    {
        $manager = new HeaderCheckerManager(
            [new AlgorithmChecker(['HS256']), new AudienceChecker('api'), new UnencodedPayloadChecker()],
            [new TokenSupport(), new JWETokenSupport()]
        );

        $manager->check(new Token('{}', $protectedHeader, []), 0);
        $manager->check(self::encryptedToken($protectedHeader), 0);
    }

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function checkedExtensions(): iterable
    {
        yield 'no critical header parameter' => [
            [
                'alg' => 'HS256',
            ],
        ];
        yield 'one extension' => [
            [
                'alg' => 'HS256',
                'b64' => false,
                'crit' => ['b64'],
            ],
        ];
        yield 'two extensions' => [
            [
                'alg' => 'HS256',
                'b64' => true,
                'aud' => 'api',
                'crit' => ['b64', 'aud'],
            ],
        ];
    }

    private static function managerFor(string $name): HeaderCheckerManager
    {
        return new HeaderCheckerManager(
            [new CallableChecker($name, static fn (mixed $value): bool => true)],
            [new TokenSupport(), new JWETokenSupport()]
        );
    }

    /**
     * @return array<string, mixed>
     */
    private static function headerWithCritical(string $name): array
    {
        return [
            $name => 'value',
            'crit' => [$name],
        ];
    }

    /**
     * @param array<string, mixed> $protectedHeader
     */
    private static function encryptedToken(array $protectedHeader): JWE
    {
        return new JWE('', '', '', null, [], $protectedHeader, null, [new Recipient([], null)]);
    }
}
