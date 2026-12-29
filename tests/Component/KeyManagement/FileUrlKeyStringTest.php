<?php

declare(strict_types=1);

namespace Jose\Tests\Component\KeyManagement;

use Jose\Component\Core\Exception\InvalidArgumentException;
use Jose\Component\Core\JWK;
use Jose\Component\KeyManagement\JWKFactory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Throwable;
use function file_get_contents;
use function sprintf;

/**
 * OpenSSL reads a string that starts with "file://" as the path of a local file. JWKFactory::fromCertificate() and
 * JWKFactory::fromKey() take the content of a certificate or of a key: such a string is refused. The methods that load
 * a file are fromCertificateFile() and fromKeyFile().
 *
 * @internal
 */
final class FileUrlKeyStringTest extends TestCase
{
    private const string REFUSED = 'A string that starts with "file://" cannot be given to "Jose\Component\KeyManagement\JWKFactory::%s()": OpenSSL reads it as the path of a local file. Call "%s()" to load a file.';

    private const string CERTIFICATE = __DIR__ . '/RSA/PEM/2048b-rsa-example-cert.pem';

    private const string KEY = __DIR__ . '/Keys/RSA/private.key';

    #[Test]
    #[DataProvider('fileUrls')]
    public function aFileUrlIsRefused(string $method, string $file, string $replacement): void
    {
        $exception = self::failureOf(static fn (): JWK => (new JWKFactory())->{$method}('file://' . $file));

        static::assertSame([InvalidArgumentException::class, sprintf(self::REFUSED, $method, $replacement)], [
            $exception::class,
            $exception->getMessage(),
        ]);
    }

    #[Test]
    #[DataProvider('fileUrls')]
    public function theFileIsStillLoadedByTheMethodForFiles(string $method, string $file, string $replacement): void
    {
        static::assertInstanceOf(JWK::class, (new JWKFactory())->{$replacement}($file));
    }

    #[Test]
    #[DataProvider('fileUrls')]
    public function theContentOfACertificateOrOfAKeyIsLoaded(string $method, string $file): void
    {
        $content = file_get_contents($file);
        static::assertIsString($content);

        static::assertInstanceOf(JWK::class, (new JWKFactory())->{$method}($content));
    }

    /**
     * OpenSSL opens a file for the lowercase prefix only: another spelling is content, and fails to load as before.
     */
    #[Test]
    public function anotherSpellingOfThePrefixFailsAsBefore(): void
    {
        $exception = self::failureOf(
            static fn (): JWK => (new JWKFactory())->fromCertificate('FILE://' . self::CERTIFICATE)
        );

        static::assertSame([InvalidArgumentException::class, 'Unable to load the certificate.'], [
            $exception::class,
            $exception->getMessage(),
        ]);
    }

    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function fileUrls(): iterable
    {
        yield 'certificate' => ['fromCertificate', self::CERTIFICATE, 'fromCertificateFile'];
        yield 'key' => ['fromKey', self::KEY, 'fromKeyFile'];
    }

    /**
     * @param callable(): JWK $callback
     */
    private static function failureOf(callable $callback): Throwable
    {
        try {
            $callback();
        } catch (Throwable $throwable) {
            return $throwable;
        }

        static::fail('No exception was thrown.');
    }
}
