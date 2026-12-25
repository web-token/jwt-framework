<?php

declare(strict_types=1);

namespace Jose\Component\Signature;

use Jose\Component\Core\Algorithm;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\Exception\InvalidArgumentException;
use Jose\Component\Core\Exception\InvalidHeaderParameterException;
use Jose\Component\Core\Exception\InvalidKeySetException;
use Jose\Component\Core\Exception\InvalidPayloadException;
use Jose\Component\Core\Exception\UnsupportedAlgorithmException;
use Jose\Component\Core\JWK;
use Jose\Component\Core\JWKSet;
use Jose\Component\Core\Util\Base64UrlSafe;
use Jose\Component\Core\Util\KeyChecker;
use Jose\Component\Signature\Algorithm\MacAlgorithm;
use Jose\Component\Signature\Algorithm\SignatureAlgorithm;
use Throwable;
use function sprintf;

final readonly class JWSVerifier implements JWSVerifierInterface
{
    public function __construct(
        private AlgorithmManager $signatureAlgorithmManager
    ) {
    }

    /**
     * Returns the algorithm manager associated to the JWSVerifier.
     */
    public function getSignatureAlgorithmManager(): AlgorithmManager
    {
        return $this->signatureAlgorithmManager;
    }

    /**
     * This method will try to verify the JWS object using the given key and for the given signature. It returns true if
     * the signature is verified, otherwise false.
     *
     * @return bool true if the verification of the signature succeeded, else false
     */
    public function verifyWithKey(JWS $jws, JWK $jwk, int $signature, ?string $detachedPayload = null): bool
    {
        return $this->verify($jws, $jwk, $signature, $detachedPayload)
            ->isVerified();
    }

    /**
     * This method will try to verify the JWS object using the given key or key set and for the given signature. The
     * key that verified the signature is carried by the returned result.
     *
     * A key that cannot be used, or that does not verify the signature, does not abort the verification: the next key
     * of the key set is tried and the reason of the failure is otherwise lost. The optional callable is called with
     * every discarded Throwable, so that those failures can be observed.
     *
     * @param JWS $jws A JWS object
     * @param JWK|JWKSet $keys The signature will be verified using that key or the keys in that key set
     * @param int $signatureIndex The index of the signature to verify
     * @param string|null $detachedPayload If not null, the detached payload as is, never Base64 URL encoded by the caller: the verifier encodes it when the signature covers its encoded form (RFC 7515 appendix F), and uses it unchanged when the "b64" header parameter is false (RFC 7797). If the input contains a payload, throws an exception.
     * @param (callable(Throwable): void)|null $onError Called with every failure met while trying the keys
     */
    public function verify(
        JWS $jws,
        JWK|JWKSet $keys,
        int $signatureIndex,
        ?string $detachedPayload = null,
        ?callable $onError = null
    ): VerificationResult {
        $jwkset = $keys instanceof JWK ? new JWKSet([$keys]) : $keys;
        if ($jwkset->count() === 0) {
            throw new InvalidKeySetException('There is no key in the key set.');
        }
        if ($jws->countSignatures() === 0) {
            throw new InvalidArgumentException('The JWS does not contain any signature.');
        }
        $this->checkPayload($jws, $detachedPayload);

        return $this->verifySignature($jws, $jwkset, $signatureIndex, $detachedPayload, $onError);
    }

    /**
     * @param (callable(Throwable): void)|null $onError
     */
    private function verifySignature(
        JWS $jws,
        JWKSet $jwkset,
        int $signatureIndex,
        ?string $detachedPayload = null,
        ?callable $onError = null
    ): VerificationResult {
        $signature = $jws->getSignature($signatureIndex);
        $input = $this->getInputToVerify($jws, $signature, $detachedPayload);
        $algorithm = $this->getAlgorithm($signature);
        foreach ($jwkset->all() as $jwk) {
            try {
                KeyChecker::checkKeyUsage($jwk, 'verification');
                KeyChecker::checkKeyAlgorithm($jwk, $algorithm->name());
                if ($algorithm->verify($jwk, $input, $signature->getSignature()) === true) {
                    return VerificationResult::success($signatureIndex, $jwk);
                }
            } catch (Throwable $throwable) {
                if ($onError !== null) {
                    $onError($throwable);
                }

                continue;
            }
        }

        return VerificationResult::failure($signatureIndex);
    }

    private function getInputToVerify(JWS $jws, Signature $signature, ?string $detachedPayload): string
    {
        $payload = $jws->getPayload();
        $isPayloadEmpty = $payload === null || $payload === '';
        $encodedProtectedHeader = $signature->getEncodedProtectedHeader() ?? '';
        $isPayloadBase64Encoded = ! $signature->hasProtectedHeaderParameter(
            'b64'
        ) || $signature->getProtectedHeaderParameter('b64') === true;
        $encodedPayload = $jws->getEncodedPayload();

        if ($isPayloadBase64Encoded && $encodedPayload !== null) {
            return sprintf('%s.%s', $encodedProtectedHeader, $encodedPayload);
        }

        $callable = $isPayloadBase64Encoded ? static fn (?string $p): string => Base64UrlSafe::encodeUnpadded(
            $p ?? ''
        )
            : static fn (?string $p): string => $p ?? '';

        $payloadToUse = $callable($isPayloadEmpty ? $detachedPayload : $payload);

        return sprintf('%s.%s', $encodedProtectedHeader, $payloadToUse);
    }

    /**
     * A payload member that is present but empty is a payload, not the absence of one: the gate uses the signal
     * getInputToVerify() uses to choose the bytes it verifies, so that the two cannot disagree.
     */
    private function checkPayload(JWS $jws, ?string $detachedPayload = null): void
    {
        $jwsCarriesPayload = $jws->getEncodedPayload() !== null;
        if ($detachedPayload !== null && $jwsCarriesPayload) {
            throw new InvalidPayloadException('A detached payload is set, but the JWS already has a payload.');
        }
        if (! $jwsCarriesPayload && $detachedPayload === null) {
            throw new InvalidPayloadException('The JWS has a detached payload, but no payload is provided.');
        }
    }

    /**
     * @return MacAlgorithm|SignatureAlgorithm
     */
    private function getAlgorithm(Signature $signature): Algorithm
    {
        $protectedHeader = $signature->getProtectedHeader();
        if (! isset($protectedHeader['alg'])) {
            throw new InvalidHeaderParameterException('No "alg" parameter set in the protected header.');
        }
        $alg = $protectedHeader['alg'];

        $algorithm = $this->signatureAlgorithmManager->get($alg);
        if (! $algorithm instanceof SignatureAlgorithm && ! $algorithm instanceof MacAlgorithm) {
            throw new UnsupportedAlgorithmException(sprintf(
                'The algorithm "%s" is not supported or is not a signature or MAC algorithm.',
                $alg
            ));
        }

        return $algorithm;
    }
}
