<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Signature;

use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\Exception\LogicException;
use Jose\Component\Core\JWK;
use Jose\Component\Signature\Algorithm\HS256;
use Jose\Component\Signature\JWSBuilder;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * @internal
 */
final class JWSBuilderCriticalHeaderParameterTest extends TestCase
{
    /**
     * @param array<string, mixed> $protectedHeader
     * @param array<string, mixed> $header
     */
    #[DataProvider('forbiddenLists')]
    #[Test]
    public function aForbiddenListOfCriticalHeaderParametersIsNotSigned(
        array $protectedHeader,
        array $header,
        string $message
    ): void {
        $builder = self::builder();

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage($message);

        $builder->addSignature(self::key(), $protectedHeader, $header);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, array<string, mixed>, string}>
     */
    public static function forbiddenLists(): iterable
    {
        $notAList = 'The protected header parameter "crit" must be a list of header parameters.';
        $duplicated = 'The protected header parameter "crit" must not contain duplicated header parameters.';
        $missing = 'The protected header parameter "crit" contains header parameters that are not in the header: ';

        yield 'a string' => [self::header('exp'), [], $notAList];
        yield 'null' => [self::header(null), [], $notAList];
        yield 'an object' => [self::header([
            'name' => 'exp',
        ]), [], $notAList];
        yield 'an integer in the list' => [self::header(['exp', 1]), [], $notAList];
        yield 'an empty list' => [
            self::header([]),
            [],
            'The protected header parameter "crit" must not be an empty list.',
        ];
        yield 'an extension listed twice' => [self::header(['exp', 'exp']), [], $duplicated];
        yield 'a missing extension' => [self::header(['exp', 'foo']), [], $missing . 'foo.'];
        yield 'a missing "b64"' => [self::header(['b64']), [], $missing . 'b64.'];
        yield 'an unprotected list' => [
            [
                'alg' => 'HS256',
                'exp' => 1,
            ],
            [
                'crit' => ['exp'],
            ],
            'The header parameter "crit" must be protected.',
        ];
        foreach (['alg', 'jku', 'jwk', 'kid', 'x5u', 'x5c', 'x5t', 'x5t#S256', 'typ', 'cty', 'crit'] as $name) {
            yield 'the header parameter ' . $name => [
                [
                    $name => 'value',
                    ...self::header(['exp', $name]),
                ],
                [],
                'The protected header parameter "crit" must only list extensions, but it contains header parameters defined by the specification: ' . $name . '.',
            ];
        }
    }

    /**
     * @param array<string, mixed> $protectedHeader
     * @param array<string, mixed> $header
     */
    #[DataProvider('allowedHeaders')]
    #[Test]
    public function anAllowedHeaderIsStillSigned(array $protectedHeader, array $header): void
    {
        $jws = self::builder()
            ->addSignature(self::key(), $protectedHeader, $header)
            ->build();

        static::assertSame($protectedHeader, $jws->getSignature(0)->getProtectedHeader());
        static::assertSame($header, $jws->getSignature(0)->getHeader());
    }

    /**
     * @return iterable<string, array{array<string, mixed>, array<string, mixed>}>
     */
    public static function allowedHeaders(): iterable
    {
        yield 'no list' => [
            [
                'alg' => 'HS256',
            ],
            [],
        ];
        yield 'one extension' => [self::header(['exp']), []];
        yield 'an extension without a value' => [
            [
                'alg' => 'HS256',
                'foo' => null,
                'crit' => ['foo'],
            ],
            [],
        ];
        yield 'an unprotected extension' => [
            self::header(['exp', 'foo']),
            [
                'foo' => 'bar',
            ],
        ];
        yield 'a name of the encryption' => [
            [
                'enc' => 'value',
                ...self::header(['enc']),
            ],
            [],
        ];
        yield 'the unencoded payload' => [
            [
                'b64' => false,
                ...self::header(['b64', 'exp']),
            ],
            [],
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private static function header(mixed $crit): array
    {
        return [
            'alg' => 'HS256',
            'exp' => 1,
            'crit' => $crit,
        ];
    }

    private static function builder(): JWSBuilder
    {
        return (new JWSBuilder(new AlgorithmManager([new HS256()])))->withPayload('{}');
    }

    private static function key(): JWK
    {
        return new JWK([
            'kty' => 'oct',
            'k' => 'AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow',
        ]);
    }
}
