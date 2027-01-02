<?php

declare(strict_types=1);

namespace Jose\Experimental\Signature;

use Jose\Component\Core\Exception\InvalidKeyException;
use Jose\Component\Core\Exception\MissingDependencyException;
use Jose\Component\Core\JWK;
use Jose\Component\Core\Util\Base64UrlSafe;
use Jose\Component\Signature\Algorithm\MacAlgorithm;
use Override;
use SensitiveParameter;
use function extension_loaded;
use function in_array;
use function is_string;
use function strlen;

/**
 * @see \Jose\Tests\Component\Signature\Algorithm\Blake2bTest
 */
final readonly class Blake2b implements MacAlgorithm
{
    private const int MINIMUM_KEY_LENGTH = 32;

    public function __construct()
    {
        if (! extension_loaded('sodium')) {
            throw new MissingDependencyException('Please install the Sodium extension');
        }
    }

    #[Override]
    public function allowedKeyTypes(): array
    {
        return ['oct'];
    }

    #[Override]
    public function name(): string
    {
        return 'BLAKE2B';
    }

    #[Override]
    public function verify(JWK $key, #[SensitiveParameter] string $input, string $signature): bool
    {
        return hash_equals($this->hash($key, $input), $signature);
    }

    #[Override]
    public function hash(JWK $key, #[SensitiveParameter] string $input): string
    {
        $k = $this->getKey($key);

        return sodium_crypto_generichash($input, $k);
    }

    private function getKey(JWK $key): string
    {
        if (! in_array($key->get('kty'), $this->allowedKeyTypes(), true)) {
            throw new InvalidKeyException('Wrong key type.');
        }
        if (! $key->has('k')) {
            throw new InvalidKeyException('The key parameter "k" is missing.');
        }
        $k = $key->get('k');
        if (! is_string($k)) {
            throw new InvalidKeyException('The key parameter "k" is invalid.');
        }
        $key = Base64UrlSafe::decodeNoPadding($k);
        if (strlen($key) < self::MINIMUM_KEY_LENGTH) {
            throw new InvalidKeyException('Key provided is shorter than 256 bits.');
        }

        return $key;
    }
}
