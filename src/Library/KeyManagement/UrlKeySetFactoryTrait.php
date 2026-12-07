<?php

declare(strict_types=1);

namespace Jose\Component\KeyManagement;

use Jose\Component\Core\Exception\JsonBoundExceededException;
use Jose\Component\Core\Exception\RuntimeException;
use Jose\Component\Core\Util\JsonConverter;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use function is_int;

/**
 * Fetches a key set from a URL the application trusts, such as one written in its configuration. The "jku" and "x5u"
 * header parameters of a token are chosen by its sender: a URL read from them must be in an exact list of trusted
 * URLs, and be fetched with redirects refused.
 *
 * This is the shared implementation of JKUFactory and X5UFactory. It is an implementation detail of those classes: it
 * is not covered by the backward compatibility promise and must not be used outside of this package. To cache the key
 * sets, give the constructor an HTTP client that caches the responses, such as Symfony's CachingHttpClient.
 *
 * @internal
 *
 * @see \Jose\Tests\Component\KeyManagement\UrlKeySetFactoryTest
 * @see \Jose\Tests\Component\KeyManagement\UrlKeySetRedirectsTest
 */
trait UrlKeySetFactoryTrait
{
    /**
     * @param bool $followRedirects   True follows the redirects of the key set URL as the HTTP client does. False, the
     *                                default, refuses them: the redirected request is never sent.
     * @param bool $allowLargeKeySets True loads a key set of more than BoundedJsonDecoder::MAX_VALUES JSON values.
     *                                False, the default, refuses it.
     */
    public function __construct(
        private readonly HttpClientInterface $client,
        private readonly bool $followRedirects = false,
        private readonly bool $allowLargeKeySets = false,
    ) {
    }

    /**
     * When redirects are refused, a response that the client reached through a redirect anyway is rejected as well.
     *
     * @param array<string, string|string[]> $header
     */
    protected function getContent(string $url, array $header = []): string
    {
        $options = [
            'headers' => $header,
        ];
        if (! $this->followRedirects) {
            $options['max_redirects'] = 0;
        }
        $response = $this->client->request('GET', $url, $options);

        if ($response->getStatusCode() >= 400) {
            throw new RuntimeException('Unable to get the key set.', $response->getStatusCode());
        }

        $redirectCount = $response->getInfo('redirect_count');
        $redirected = is_int($redirectCount) && $redirectCount > 0;
        if (! $this->followRedirects && ($redirected || $response->getStatusCode() >= 300)) {
            throw new RuntimeException('Unable to get the key set: redirects are refused.', $response->getStatusCode());
        }

        return $response->getContent();
    }

    /**
     * Decodes the key set fetched from a URL. A key set of more than BoundedJsonDecoder::MAX_VALUES JSON values is
     * refused, unless the constructor was told to allow large key sets.
     *
     * @throws JsonBoundExceededException if the key set holds too many JSON values and large key sets are refused
     */
    private function decodeKeySet(string $content): mixed
    {
        return JsonConverter::decode($content, $this->allowLargeKeySets);
    }
}
