<?php

declare(strict_types=1);

namespace Jose\Component\Signature\Algorithm;

use Jose\Component\Core\Exception\InvalidArgumentException;
use Jose\Component\Core\Exception\LogicException;
use Jose\Component\Core\Exception\UnsupportedCurveException;
use Jose\Component\Core\JWK;
use Jose\Component\Core\Util\OKPKey;
use Override;

/**
 * The polymorphic "EdDSA" algorithm of RFC 8037 section 3.1, restricted to the Ed25519 curve as it always was in
 * this library. It verifies signatures only.
 *
 * RFC 9864 section 4.1.2 deprecates the identifier in favour of the fully-specified "Ed25519" and "Ed448": the name
 * of the algorithm alone must say which curve is in use. Signing with it was deprecated in 4.3.0 and is refused
 * since 5.0.0; verifying keeps working for the tokens already in circulation. Use "Ed25519" (or "Ed448") to sign:
 * the keys are unchanged, only the "alg" value differs.
 */
final readonly class EdDSA extends AbstractEdDSA
{
    #[Override]
    public function name(): string
    {
        return 'EdDSA';
    }

    /**
     * Issuing a new token with the deprecated identifier is what RFC 9864 asks to stop; verifying the tokens already
     * in circulation is not, so only signing is refused.
     *
     * @throws LogicException always
     */
    #[Override]
    public function sign(JWK $key, string $input): string
    {
        throw new LogicException(
            'Signing with the "EdDSA" algorithm is not possible. Use the fully-specified "Ed25519" algorithm instead: the key is unchanged, only the "alg" value differs.'
        );
    }

    #[Override]
    protected static function curve(): string
    {
        return OKPKey::CURVE_ED25519;
    }

    #[Override]
    protected function curveMismatchException(): InvalidArgumentException
    {
        return new UnsupportedCurveException('Unsupported curve.');
    }
}
