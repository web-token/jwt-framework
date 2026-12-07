<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Checker\Stub;

use InvalidArgumentException;
use Jose\Component\Checker\TokenHeaders;
use Jose\Component\Checker\TokenTypeSupport;
use Jose\Component\Core\JWT;
use Override;

final readonly class TokenSupport implements TokenTypeSupport
{
    #[Override]
    public function retrieveTokenHeaders(JWT $jwt, int $index): TokenHeaders
    {
        if (! $jwt instanceof Token) {
            throw new InvalidArgumentException('Unsupported token.');
        }

        return new TokenHeaders($jwt->getProtectedHeader(), $jwt->getUnprotectedHeader());
    }

    #[Override]
    public function supports(JWT $jwt): bool
    {
        return $jwt instanceof Token;
    }
}
