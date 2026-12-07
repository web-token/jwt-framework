<?php

declare(strict_types=1);

namespace Jose\Tests\Component\KeyManagement;

use Jose\Component\Core\Exception\InvalidArgumentException;
use Jose\Component\Core\Exception\InvalidKeyException;
use Jose\Component\Core\JWK;
use Jose\Component\KeyManagement\JWKFactory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function file_get_contents;
use function restore_error_handler;
use function set_error_handler;
use function sprintf;
use const E_USER_DEPRECATED;

/**
 * OpenSSL reads a string that starts with "file://" as the path of a local file. JWKFactory::fromCertificate() and
 * JWKFactory::fromKey() take the content of a certificate or of a key: such a string is deprecated, and refused in
 * 5.0.0. The methods that load a file are fromCertificateFile() and fromKeyFile().
 *
 * @internal
 */
final class FileUrlKeyStringTest extends TestCase
{
    private const DEPRECATION = 'Since web-token/jwt-framework 4.4.0: Passing a string that starts with "file://" to "Jose\Component\KeyManagement\JWKFactory::%s()" is deprecated and will be refused in 5.0.0: OpenSSL reads it as the path of a local file. Call "%s()" to load a file.';

    private const CERTIFICATE = __DIR__ . '/RSA/PEM/2048b-rsa-example-cert.pem';

    private const KEY = __DIR__ . '/Keys/RSA/private.key';

    #[Test]
    public function aCertificateFileUrlIsDeprecatedAndStillLoaded(): void
    {
        $key = null;
        $deprecations = self::collectDeprecations(static function () use (&$key): void {
            $key = (new JWKFactory())->fromCertificate('file://' . self::CERTIFICATE);
        });

        static::assertSame([sprintf(self::DEPRECATION, 'fromCertificate', 'fromCertificateFile')], $deprecations);
        static::assertInstanceOf(JWK::class, $key);
        static::assertSame('RSA', $key->get('kty'));
    }

    #[Test]
    public function aKeyFileUrlIsDeprecatedAndFailsAsBefore(): void
    {
        $exception = null;
        $deprecations = self::collectDeprecations(static function () use (&$exception): void {
            try {
                (new JWKFactory())->fromKey('file://' . self::KEY);
            } catch (InvalidKeyException $failure) {
                $exception = $failure;
            }
        });

        static::assertSame([sprintf(self::DEPRECATION, 'fromKey', 'fromKeyFile')], $deprecations);
        static::assertInstanceOf(InvalidKeyException::class, $exception);
        static::assertSame('Unable to load the key', $exception->getMessage());
    }

    #[Test]
    #[DataProvider('contents')]
    public function theContentOfACertificateOrOfAKeyIsLoadedSilently(string $method, string $file): void
    {
        $content = file_get_contents($file);
        static::assertIsString($content);
        $key = null;
        $deprecations = self::collectDeprecations(static function () use ($method, $content, &$key): void {
            $key = (new JWKFactory())->{$method}($content);
        });

        static::assertSame([], $deprecations);
        static::assertInstanceOf(JWK::class, $key);
    }

    /**
     * OpenSSL opens a file for the lowercase prefix only: the other spellings are content, and stay silent.
     */
    #[Test]
    public function anotherSpellingOfThePrefixIsNotDeprecated(): void
    {
        $exception = null;
        $deprecations = self::collectDeprecations(static function () use (&$exception): void {
            try {
                (new JWKFactory())->fromCertificate('FILE://' . self::CERTIFICATE);
            } catch (InvalidArgumentException $failure) {
                $exception = $failure;
            }
        });

        static::assertSame([], $deprecations);
        static::assertSame([InvalidArgumentException::class, 'Unable to load the certificate.'], [
            $exception::class,
            $exception->getMessage(),
        ]);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function contents(): iterable
    {
        yield 'certificate' => ['fromCertificate', self::CERTIFICATE];
        yield 'key' => ['fromKey', self::KEY];
    }

    /**
     * @param callable(): void $callback
     *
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
