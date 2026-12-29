<?php

declare(strict_types=1);

namespace Jose\Component\Signature;

use Jose\Component\Checker\HeaderCheckerManagerInterface;
use Jose\Component\Core\Exception\InvalidArgumentException;
use Jose\Component\Core\Exception\InvalidTokenException;
use Jose\Component\Core\JWK;
use Jose\Component\Core\JWKSet;
use Jose\Component\Signature\Serializer\JWSSerializerManager;
use SensitiveParameter;
use Throwable;
use function sprintf;

/**
 * @see \Jose\Tests\Component\Signature\JWSLoaderTest
 */
final readonly class JWSLoader implements JWSLoaderInterface
{
    /**
     * The maximum number of signatures of a token when no other is set.
     */
    public const int DEFAULT_MAX_SIGNATURES = 10;

    /**
     * @param int $maxSignatures A token with more signatures is rejected before any of them is processed
     */
    public function __construct(
        private JWSSerializerManager $serializerManager,
        private JWSVerifierInterface $jwsVerifier,
        private ?HeaderCheckerManagerInterface $headerCheckerManager,
        private int $maxSignatures = self::DEFAULT_MAX_SIGNATURES
    ) {
        if ($maxSignatures < 1) {
            throw new InvalidArgumentException('The maximum number of signatures must be a positive integer.');
        }
    }

    /**
     * Returns the JWSVerifier associated to the JWSLoader.
     */
    public function getJwsVerifier(): JWSVerifierInterface
    {
        return $this->jwsVerifier;
    }

    /**
     * Returns the Header Checker Manager associated to the JWSLoader.
     */
    public function getHeaderCheckerManager(): ?HeaderCheckerManagerInterface
    {
        return $this->headerCheckerManager;
    }

    /**
     * Returns the JWSSerializer associated to the JWSLoader.
     */
    public function getSerializerManager(): JWSSerializerManager
    {
        return $this->serializerManager;
    }

    /**
     * This method will try to load and verify the token using the given key or key set. The JWS, the index of the
     * verified signature and the key that verified it are carried by the returned result, otherwise an exception is
     * thrown.
     *
     * The failure semantics are unchanged, but the last error met along the way - a serialization failure, a rejected
     * header or a key that could not verify the signature - is chained as the previous exception, so that the reason of
     * the failure remains available to the caller.
     *
     * @param string $token A string that represents a JWS
     * @param JWK|JWKSet $keys The signature will be verified using that key or the keys in that key set
     * @param string|null $payload If not null, the detached payload as is, never Base64 URL encoded by the caller: the verifier encodes it when the signature covers its encoded form (RFC 7515 appendix F), and uses it unchanged when the "b64" header parameter is false (RFC 7797)
     */
    public function loadAndVerify(
        #[SensitiveParameter]
        string $token,
        JWK|JWKSet $keys,
        ?string $payload = null
    ): LoadingResult {
        $lastError = null;
        try {
            $jws = $this->serializerManager->unserialize($token);
            $nbSignatures = $jws->countSignatures();
            if ($nbSignatures > $this->maxSignatures) {
                throw new InvalidArgumentException(sprintf(
                    'The token has too many signatures. The maximum allowed number is %d.',
                    $this->maxSignatures
                ));
            }
            for ($i = 0; $i < $nbSignatures; ++$i) {
                $result = $this->processSignature($jws, $keys, $i, $payload, $lastError);
                $key = $result?->getKey();
                if ($key !== null) {
                    return new LoadingResult($jws, $i, $key);
                }
            }
        } catch (Throwable $throwable) {
            $lastError = $throwable;
        }

        throw new InvalidTokenException('Unable to load and verify the token.', 0, $lastError);
    }

    private function processSignature(
        JWS $jws,
        JWK|JWKSet $keys,
        int $signature,
        ?string $payload,
        ?Throwable &$lastError
    ): ?VerificationResult {
        try {
            if ($this->headerCheckerManager !== null) {
                $this->headerCheckerManager->check($jws, $signature);
            }

            return $this->jwsVerifier->verify(
                $jws,
                $keys,
                $signature,
                $payload,
                static function (Throwable $throwable) use (&$lastError): void {
                    $lastError = $throwable;
                }
            );
        } catch (Throwable $throwable) {
            $lastError = $throwable;

            return null;
        }
    }
}
