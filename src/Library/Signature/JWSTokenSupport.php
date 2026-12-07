<?php

declare(strict_types=1);

namespace Jose\Component\Signature;

use Jose\Component\Checker\TokenHeaders;
use Jose\Component\Checker\TokenTypeSupport;
use Jose\Component\Core\Exception\InvalidArgumentException;
use Jose\Component\Core\JWT;
use Override;

final class JWSTokenSupport implements TokenTypeSupport
{
    #[Override]
    public function supports(JWT $jwt): bool
    {
        return $jwt instanceof JWS;
    }

    #[Override]
    public function retrieveTokenHeaders(JWT $jwt, int $index): TokenHeaders
    {
        if (! $jwt instanceof JWS) {
            return new TokenHeaders();
        }

        if ($index > $jwt->countSignatures()) {
            throw new InvalidArgumentException('Unknown signature index.');
        }
        $signature = $jwt->getSignature($index);

        return new TokenHeaders($signature->getProtectedHeader(), $signature->getHeader());
    }
}
