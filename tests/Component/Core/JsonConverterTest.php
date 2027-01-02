<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Core;

use Jose\Component\Core\Exception\InvalidArgumentException;
use Jose\Component\Core\Exception\JsonBoundExceededException;
use Jose\Component\Core\Util\JsonConverter;
use JsonException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use ReflectionMethod;
use function restore_error_handler;
use function set_error_handler;
use function sprintf;
use function str_repeat;
use const E_USER_DEPRECATED;
use const JSON_ERROR_CTRL_CHAR;
use const JSON_ERROR_DEPTH;
use const JSON_ERROR_SYNTAX;
use const JSON_ERROR_UTF8;

/**
 * @internal
 */
final class JsonConverterTest extends TestCase
{
    private const string REFUSED = 'The JSON document holds more JSON values than the 4096 that are decoded.';

    #[Test]
    public function iCanConvertAnObjectIntoAJsonString(): void
    {
        static::assertSame('{"foo":"BAR"}', JsonConverter::encode([
            'foo' => 'BAR',
        ]));
        static::assertSame([
            'foo' => 'BAR',
        ], JsonConverter::decode('{"foo":"BAR"}'));
    }

    /**
     * The message names the error of json_decode(), whose exception is chained as a copy with its code.
     */
    #[Test]
    #[DataProvider('invalidDocuments')]
    public function anInvalidDocumentIsRejectedWithTheErrorOfJsonDecode(string $json, string $error, int $code): void
    {
        try {
            JsonConverter::decode($json);
            static::fail('The document should have been rejected.');
        } catch (InvalidArgumentException $exception) {
            static::assertSame(InvalidArgumentException::class, $exception::class);
            static::assertSame('The JSON document is not valid: ' . $error . '.', $exception->getMessage());
            static::assertSame($code, $exception->getCode());
            static::assertInstanceOf(JsonException::class, $exception->getPrevious());
            static::assertSame($error, $exception->getPrevious()->getMessage());
        }
    }

    #[Test]
    public function aDocumentNestedTooDeeplyIsRejectedForItsDepth(): void
    {
        $this->expectException(JsonBoundExceededException::class);
        $this->expectExceptionMessage('The JSON document is nested too deeply.');
        $this->expectExceptionCode(JSON_ERROR_DEPTH);

        JsonConverter::decode(str_repeat('[', 600) . str_repeat(']', 600));
    }

    /**
     * A document of more than 4096 values is refused, unless the second argument is true. No deprecation is raised.
     *
     * @param list<bool> $arguments
     */
    #[Test]
    #[DataProvider('bounds')]
    public function theValuesOfADocumentAreBoundedUnlessTheSecondArgumentIsTrue(
        array $arguments,
        int $values,
        bool $decoded
    ): void {
        $document = '[' . str_repeat('0,', $values - 1) . '0]';
        $result = null;
        $exception = null;
        $deprecations = self::collectDeprecations(static function () use ($document, $arguments, &$result, &$exception): void {
            try {
                $result = JsonConverter::decode($document, ...$arguments);
            } catch (InvalidArgumentException $failure) {
                $exception = $failure;
            }
        });

        static::assertSame([], $deprecations);
        if ($decoded) {
            static::assertNull($exception);
            static::assertCount($values, $result);

            return;
        }
        static::assertNull($result);
        static::assertSame([JsonBoundExceededException::class, self::REFUSED, 0], [
            $exception::class,
            $exception->getMessage(),
            $exception->getCode(),
        ]);
    }

    #[Test]
    public function theBoundIsADeclaredBooleanArgumentThatRefusesByDefault(): void
    {
        $parameters = (new ReflectionMethod(JsonConverter::class, 'decode'))->getParameters();

        static::assertCount(2, $parameters);
        static::assertSame('unbounded', $parameters[1]->getName());
        static::assertSame('bool', (string) $parameters[1]->getType());
        static::assertTrue($parameters[1]->isDefaultValueAvailable());
        static::assertFalse($parameters[1]->getDefaultValue());
    }

    /**
     * @return iterable<string, array{string, string, int}>
     */
    public static function invalidDocuments(): iterable
    {
        yield 'syntax' => ['{', 'Syntax error', JSON_ERROR_SYNTAX];
        yield 'invalid UTF-8' => ["\"\xff\"", 'Malformed UTF-8 characters, possibly incorrectly encoded', JSON_ERROR_UTF8];
        yield 'control character' => ["\"\x01\"", 'Control character error, possibly incorrectly encoded', JSON_ERROR_CTRL_CHAR];
    }

    /**
     * @return iterable<string, array{list<bool>, int, bool}>
     */
    public static function bounds(): iterable
    {
        $arguments = [
            'without a second argument' => [],
            'true' => [true],
            'false' => [false],
        ];
        foreach ($arguments as $name => $argument) {
            yield sprintf('%s, 4096 values', $name) => [$argument, 4096, true];
        }
        yield 'without a second argument, 4097 values' => [[], 4097, false];
        yield 'true, 4097 values' => [[true], 4097, true];
        yield 'false, 4097 values' => [[false], 4097, false];
    }

    /**
     * @return list<string>
     */
    private static function collectDeprecations(callable $callback): array
    {
        $deprecations = [];
        set_error_handler(static function (int $type, string $message) use (&$deprecations): bool {
            $deprecations[] = $message;

            return true;
        }, E_USER_DEPRECATED);

        try {
            $callback();
        } finally {
            restore_error_handler();
        }

        return $deprecations;
    }
}
