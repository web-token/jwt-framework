<?php

declare(strict_types=1);

namespace Jose\Component\Encryption;

use Jose\Component\Checker\TokenHeaders;
use Jose\Component\Checker\TokenTypeSupport;
use Jose\Component\Core\JWT;
use Override;

final class JWETokenSupport implements TokenTypeSupport
{
    #[Override]
    public function supports(JWT $jwt): bool
    {
        return $jwt instanceof JWE;
    }

    #[Override]
    public function retrieveTokenHeaders(JWT $jwt, int $index): TokenHeaders
    {
        if (! $jwt instanceof JWE) {
            return new TokenHeaders();
        }
        $recipient = $jwt->getRecipient($index)
            ->getHeader();

        return new TokenHeaders(
            $jwt->getSharedProtectedHeader(),
            array_merge($jwt->getSharedHeader(), $recipient)
        );
    }
}
