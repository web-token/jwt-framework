<?php

declare(strict_types=1);

namespace Jose\Component\Encryption\Algorithm\KeyEncryption;

use Jose\Component\Core\JWK;
use Jose\Component\Encryption\Algorithm\KeyEncryption\Util\AESKeyWrap;
use Override;

abstract readonly class ECDHSSAESKW extends AbstractECDHAESKW
{
    /**
     * @param array<string, mixed> $complete_header
     */
    #[Override]
    public function wrapAgreementKey(
        JWK $recipientKey,
        ?JWK $senderKey,
        string $cek,
        int $encryption_key_length,
        array $complete_header
    ): WrappedKey {
        $ecdh_ss = new ECDHSS();
        $agreement = $ecdh_ss->getAgreementKey(
            $this->getKeyLength(),
            $this->name(),
            $recipientKey->toPublic(),
            $senderKey,
            $complete_header
        );
        $wrapper = $this->getWrapper();

        return new WrappedKey($wrapper::wrap($agreement->getKey(), $cek), $agreement->getAdditionalHeader());
    }

    /**
     * @param array<string, mixed> $complete_header
     */
    #[Override]
    public function unwrapAgreementKey(
        JWK $recipientKey,
        ?JWK $senderKey,
        string $encrypted_cek,
        int $encryption_key_length,
        array $complete_header
    ): string {
        $ecdh_ss = new ECDHSS();
        $agreement = $ecdh_ss->getAgreementKey(
            $this->getKeyLength(),
            $this->name(),
            $recipientKey,
            $senderKey,
            $complete_header
        );
        $wrapper = $this->getWrapper();

        return AESKeyWrap::unwrap($wrapper, $agreement->getKey(), $encrypted_cek);
    }
}
