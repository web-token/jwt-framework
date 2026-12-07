<?php

declare(strict_types=1);

namespace Jose\Rsa15\KeyEncryption;

use Jose\Component\Encryption\Algorithm\KeyEncryption\RSA;
use Jose\Component\Encryption\Algorithm\KeyEncryption\Util\RSACrypt;
use Override;

/**
 * The RSA1_5 key encryption algorithm (RSAES-PKCS1-v1_5) of RFC 7518, section 4.2.
 *
 * Its padding is vulnerable to the Bleichenbacher adaptive chosen-ciphertext attack. Use RSA-OAEP-256 instead
 * whenever the other party supports it.
 *
 * The class is not final because the deprecated Jose\Component\Encryption\Algorithm\KeyEncryption\RSA15 extends it
 * until 5.0.0.
 */
readonly class RSA15 extends RSA
{
    #[Override]
    public function name(): string
    {
        return 'RSA1_5';
    }

    #[Override]
    protected function getEncryptionMode(): int
    {
        return RSACrypt::ENCRYPTION_PKCS1;
    }

    #[Override]
    protected function getHashAlgorithm(): ?string
    {
        return null;
    }
}
