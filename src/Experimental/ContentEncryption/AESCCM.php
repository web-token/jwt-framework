<?php

declare(strict_types=1);

namespace Jose\Experimental\ContentEncryption;

use Jose\Component\Core\Exception\DecryptionFailedException;
use Jose\Component\Core\Exception\EncryptionFailedException;
use Jose\Component\Encryption\Algorithm\ContentEncryptionAlgorithm;
use Jose\Component\Encryption\Algorithm\EncryptedContent;
use Override;
use SensitiveParameter;
use function strlen;
use const OPENSSL_RAW_DATA;

abstract readonly class AESCCM implements ContentEncryptionAlgorithm
{
    #[Override]
    public function allowedKeyTypes(): array
    {
        return []; // Irrelevant
    }

    #[Override]
    public function encryptContent(
        string $data,
        string $cek,
        string $iv,
        ?string $aad,
        string $encoded_protected_header
    ): EncryptedContent {
        $calculated_aad = $encoded_protected_header;
        if ($aad !== null) {
            $calculated_aad .= '.' . $aad;
        }
        $tag = '';
        $result = openssl_encrypt(
            $data,
            $this->getMode(),
            $cek,
            OPENSSL_RAW_DATA,
            $iv,
            $tag,
            $calculated_aad,
            $this->getTagLength()
        );
        if ($result === false) {
            throw new EncryptionFailedException('Unable to encrypt the content');
        }

        return new EncryptedContent($result, $tag);
    }

    #[Override]
    public function decryptContent(
        string $data,
        #[SensitiveParameter]
        string $cek,
        string $iv,
        ?string $aad,
        string $encoded_protected_header,
        string $tag
    ): string {
        if (strlen($tag) !== $this->getTagLength()) {
            throw new DecryptionFailedException('Unable to decrypt the content');
        }
        $calculated_aad = $encoded_protected_header;
        if ($aad !== null) {
            $calculated_aad .= '.' . $aad;
        }

        $result = openssl_decrypt($data, $this->getMode(), $cek, OPENSSL_RAW_DATA, $iv, $tag, $calculated_aad);
        if ($result === false) {
            throw new DecryptionFailedException('Unable to decrypt the content');
        }

        return $result;
    }

    abstract protected function getMode(): string;

    abstract protected function getTagLength(): int;
}
