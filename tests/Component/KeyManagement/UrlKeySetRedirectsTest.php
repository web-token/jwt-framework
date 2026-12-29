<?php

declare(strict_types=1);

namespace Jose\Tests\Component\KeyManagement;

use Jose\Component\Core\Exception\RuntimeException;
use Jose\Component\Core\JWKSet;
use Jose\Component\KeyManagement\JKUFactory;
use Jose\Component\KeyManagement\X5UFactory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Contracts\HttpClient\Exception\RedirectionExceptionInterface;
use TypeError;
use function array_keys;
use function file_get_contents;
use function json_encode;
use function restore_error_handler;
use function set_error_handler;
use const E_USER_DEPRECATED;
use const JSON_THROW_ON_ERROR;

/**
 * @internal
 */
final class UrlKeySetRedirectsTest extends TestCase
{
    private const string URL = 'https://keys.example.com/jwks';

    private const string TARGET = 'http://127.0.0.1:8080/admin/cache/purge?all=1';

    private const string KEY_SET = '{"keys":[{"kty":"oct","kid":"target","k":"dGFyZ2V0"}]}';

    private const string REFUSED = 'Unable to get the key set: redirects are refused.';

    /**
     * @var list<string>
     */
    private array $requestedUrls = [];

    /**
     * @param class-string<JKUFactory|X5UFactory> $factory
     * @param list<bool>                          $policy
     */
    #[Test]
    #[DataProvider('factoriesThatRefuseRedirects')]
    public function aRedirectIsNotFollowedWhenRedirectsAreRefused(
        string $factory,
        string $document,
        array $policy
    ): void {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage(self::REFUSED);
        $this->expectExceptionCode(302);

        try {
            (new $factory($this->getRedirectingHttpClient($document), ...$policy))->loadFromUrl(self::URL);
        } finally {
            static::assertSame([self::URL], $this->requestedUrls);
        }
    }

    /**
     * @param class-string<JKUFactory|X5UFactory> $factory
     * @param list<bool>                          $policy
     */
    #[Test]
    #[DataProvider('factoriesThatRefuseRedirects')]
    public function aKeySetFetchedThroughARedirectIsRejectedWhenRedirectsAreRefused(
        string $factory,
        string $document,
        array $policy
    ): void {
        $client = new MockHttpClient(new MockResponse($document, [
            'redirect_count' => 1,
            'url' => self::TARGET,
        ]));

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage(self::REFUSED);

        (new $factory($client, ...$policy))->loadFromUrl(self::URL);
    }

    /**
     * @param list<bool> $policy
     */
    #[Test]
    #[DataProvider('redirectStatusCodes')]
    public function aRedirectAnswerIsRejectedWhenRedirectsAreRefused(int $statusCode, array $policy): void
    {
        $client = new MockHttpClient(new MockResponse('', [
            'http_code' => $statusCode,
            'response_headers' => ['Location: ' . self::TARGET],
        ]));

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage(self::REFUSED);
        $this->expectExceptionCode($statusCode);

        (new JKUFactory($client, ...$policy))->loadFromUrl(self::URL);
    }

    /**
     * @param class-string<JKUFactory|X5UFactory> $factory
     * @param list<bool>                          $policy
     */
    #[Test]
    #[DataProvider('factoriesThatRefuseRedirects')]
    public function aKeySetServedWithoutRedirectIsLoadedWhenRedirectsAreRefused(
        string $factory,
        string $document,
        array $policy
    ): void {
        $maxRedirects = null;
        $client = new MockHttpClient(static function (string $method, string $url, array $options) use (
            $document,
            &$maxRedirects
        ): MockResponse {
            $maxRedirects = $options['max_redirects'] ?? null;

            return new MockResponse($document);
        });

        $keySet = (new $factory($client, ...$policy))->loadFromUrl(self::URL);

        static::assertSame(['target'], array_keys($keySet->all()));
        static::assertSame(0, $maxRedirects);
    }

    /**
     * @param class-string<JKUFactory|X5UFactory> $factory
     */
    #[Test]
    #[DataProvider('factories')]
    public function aRedirectIsFollowedWithoutDeprecationWhenRedirectsAreFollowed(
        string $factory,
        string $document
    ): void {
        $instance = new $factory($this->getRedirectingHttpClient($document), true);

        $keySet = null;
        $deprecations = $this->collectDeprecations(static function () use ($instance, &$keySet): void {
            $keySet = $instance->loadFromUrl(self::URL);
        });

        static::assertSame([], $deprecations);
        static::assertInstanceOf(JWKSet::class, $keySet);
        static::assertSame(['target'], array_keys($keySet->all()));
        static::assertSame([self::URL, self::TARGET], $this->requestedUrls);
    }

    #[Test]
    public function theRedirectSettingsOfTheClientAreKeptWhenRedirectsAreFollowed(): void
    {
        $maxRedirects = null;
        $client = (new MockHttpClient(static function (string $method, string $url, array $options) use (
            &$maxRedirects
        ): MockResponse {
            $maxRedirects = $options['max_redirects'] ?? null;

            return new MockResponse(self::KEY_SET);
        }))->withOptions([
            'max_redirects' => 3,
        ]);

        (new JKUFactory($client, true))->loadFromUrl(self::URL);

        static::assertSame(3, $maxRedirects);
    }

    #[Test]
    public function aRedirectTheClientDoesNotFollowFailsAsBeforeWhenRedirectsAreFollowed(): void
    {
        $client = new MockHttpClient(new MockResponse('', [
            'http_code' => 302,
            'response_headers' => ['Location: ' . self::TARGET],
        ]));

        $this->expectException(RedirectionExceptionInterface::class);

        (new JKUFactory($client, true))->loadFromUrl(self::URL);
    }

    #[Test]
    #[DataProvider('invalidPolicies')]
    public function theRedirectPolicyIsABoolean(mixed $policy): void
    {
        $this->expectException(TypeError::class);

        new X5UFactory(new MockHttpClient(), $policy);
    }

    /**
     * @return iterable<string, array{class-string<JKUFactory|X5UFactory>, string}>
     */
    public static function factories(): iterable
    {
        yield 'JKU' => [JKUFactory::class, self::KEY_SET];
        yield 'X5U' => [X5UFactory::class, self::getCertificateSet()];
    }

    /**
     * @return iterable<string, array{class-string<JKUFactory|X5UFactory>, string, list<bool>}>
     */
    public static function factoriesThatRefuseRedirects(): iterable
    {
        yield 'JKU by default' => [JKUFactory::class, self::KEY_SET, []];
        yield 'JKU with false' => [JKUFactory::class, self::KEY_SET, [false]];
        yield 'X5U by default' => [X5UFactory::class, self::getCertificateSet(), []];
        yield 'X5U with false' => [X5UFactory::class, self::getCertificateSet(), [false]];
    }

    /**
     * @return iterable<string, array{int, list<bool>}>
     */
    public static function redirectStatusCodes(): iterable
    {
        foreach ([
            'by default' => [],
            'with false' => [false],
        ] as $name => $policy) {
            yield 'Multiple Choices ' . $name => [300, $policy];
            yield 'Moved Permanently ' . $name => [301, $policy];
            yield 'See Other ' . $name => [303, $policy];
            yield 'Temporary Redirect ' . $name => [307, $policy];
            yield 'Permanent Redirect ' . $name => [308, $policy];
        }
    }

    /**
     * @return iterable<string, array{mixed}>
     */
    public static function invalidPolicies(): iterable
    {
        yield 'null' => [null];
        yield 'string' => ['false'];
        yield 'integer' => [0];
        yield 'array' => [[]];
    }

    private static function getCertificateSet(): string
    {
        return json_encode([
            'target' => file_get_contents(__DIR__ . '/RSA/PEM/2048b-rsa-example-cert.pem'),
        ], JSON_THROW_ON_ERROR);
    }

    /**
     * Answers the key set URL with a redirect to TARGET, and follows it as the clients of Symfony do, unless the
     * request sets "max_redirects" to 0. Every URL it is asked for, the redirect target included, is recorded.
     */
    private function getRedirectingHttpClient(string $document): MockHttpClient
    {
        return new MockHttpClient(function (string $method, string $url, array $options) use (
            $document
        ): MockResponse {
            $this->requestedUrls[] = $url;
            if (($options['max_redirects'] ?? 20) <= 0) {
                return new MockResponse('', [
                    'http_code' => 302,
                    'response_headers' => ['Location: ' . self::TARGET],
                ]);
            }
            $this->requestedUrls[] = self::TARGET;

            return new MockResponse($document, [
                'redirect_count' => 1,
                'url' => self::TARGET,
            ]);
        });
    }

    /**
     * @param callable(): void $callback
     *
     * @return list<string>
     */
    private function collectDeprecations(callable $callback): array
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
