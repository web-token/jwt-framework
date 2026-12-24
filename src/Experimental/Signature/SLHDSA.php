<?php

declare(strict_types=1);

namespace Jose\Experimental\Signature;

use Jose\Component\Core\Exception\InvalidKeyException;
use Jose\Component\Core\JWK;
use Jose\Component\Core\Util\Base64UrlSafe;
use Jose\Component\Signature\Algorithm\SignatureAlgorithm;
use Jose\Experimental\KeyManagement\SLHDSAKey;
use Override;
use ParagonIE\PQCrypto\Compat;
use SensitiveParameter;
use function strlen;

/**
 * Pure SLH-DSA with an empty context, per draft-ietf-cose-sphincs-plus-11.
 */
abstract readonly class SLHDSA implements SignatureAlgorithm
{
    public function __construct()
    {
        SLHDSAKey::assertSupported();
    }

    public static function isSupported(): bool
    {
        return SLHDSAKey::isSupported();
    }

    #[Override]
    public function allowedKeyTypes(): array
    {
        return ['AKP'];
    }

    #[Override]
    public function sign(JWK $key, #[SensitiveParameter] string $input): string
    {
        SLHDSAKey::checkKey($key, $this->name());
        if (! $key->has('priv')) {
            throw new InvalidKeyException('The AKP key is not private');
        }

        return Compat::slhdsa_sign(
            Base64UrlSafe::decodeNoPadding($key->getString('priv')),
            $input,
            SLHDSAKey::HASHES[$this->name()],
            'small',
            ''
        )->bytes();
    }

    #[Override]
    public function verify(JWK $key, #[SensitiveParameter] string $input, string $signature): bool
    {
        if ($signature === '') {
            return false;
        }
        SLHDSAKey::checkKey($key, $this->name());
        if (strlen($signature) !== SLHDSAKey::SIGNATURE_LENGTH) {
            return false;
        }

        return Compat::slhdsa_verify(
            Base64UrlSafe::decodeNoPadding($key->getString('pub')),
            $signature,
            $input,
            SLHDSAKey::HASHES[$this->name()],
            'small',
            ''
        );
    }
}
