<?php

declare(strict_types=1);

namespace Jose\Component\Encryption\Serializer;

use Jose\Component\Core\Exception\InvalidSerializationException;
use Jose\Component\Core\Exception\UnrecognizedSerializationException;
use Jose\Component\Core\Util\Base64UrlSafe;
use Jose\Component\Core\Util\BoundedJsonDecoder;
use Jose\Component\Core\Util\JsonConverter;
use Jose\Component\Core\Util\SerializationFields;
use Jose\Component\Encryption\JWE;
use Jose\Component\Encryption\Recipient;
use Override;
use function count;
use function is_array;

final readonly class JSONFlattenedSerializer implements JWESerializer
{
    public const NAME = 'jwe_json_flattened';

    #[Override]
    public function displayName(): string
    {
        return 'JWE JSON Flattened';
    }

    #[Override]
    public function name(): string
    {
        return self::NAME;
    }

    #[Override]
    public function serialize(JWE $jwe, ?int $recipientIndex = null): string
    {
        $recipientIndex ??= 0;
        $recipient = $jwe->getRecipient($recipientIndex);
        $data = [
            'ciphertext' => Base64UrlSafe::encodeUnpadded($jwe->getCiphertext() ?? ''),
            'iv' => Base64UrlSafe::encodeUnpadded($jwe->getIV() ?? ''),
            'tag' => Base64UrlSafe::encodeUnpadded($jwe->getTag() ?? ''),
        ];
        if ($jwe->getAAD() !== null) {
            $data['aad'] = Base64UrlSafe::encodeUnpadded($jwe->getAAD());
        }
        if (count($jwe->getSharedProtectedHeader()) !== 0) {
            $data['protected'] = $jwe->getEncodedSharedProtectedHeader();
        }
        if (count($jwe->getSharedHeader()) !== 0) {
            $data['unprotected'] = $jwe->getSharedHeader();
        }
        if (count($recipient->getHeader()) !== 0) {
            $data['header'] = $recipient->getHeader();
        }
        if ($recipient->getEncryptedKey() !== null) {
            $data['encrypted_key'] = Base64UrlSafe::encodeUnpadded($recipient->getEncryptedKey());
        }

        return JsonConverter::encode($data);
    }

    #[Override]
    public function unserialize(string $input): JWE
    {
        $json = new BoundedJsonDecoder();
        $data = $json->decodeSerialization($input);
        if (! is_array($data)) {
            throw new UnrecognizedSerializationException('Unsupported input.');
        }
        $this->checkData($data);

        $ciphertext = Base64UrlSafe::decodeNoPadding(SerializationFields::requiredString($data, 'ciphertext'));
        $iv = Base64UrlSafe::decodeNoPadding(SerializationFields::requiredString($data, 'iv'));
        $tag = Base64UrlSafe::decodeNoPadding(SerializationFields::requiredString($data, 'tag'));
        $encodedAad = SerializationFields::string($data, 'aad');
        $aad = $encodedAad === null ? null : Base64UrlSafe::decodeNoPadding($encodedAad);
        [$encodedSharedProtectedHeader, $sharedProtectedHeader, $sharedHeader] = $this->processHeaders($data, $json);
        $encodedEncryptedKey = SerializationFields::string($data, 'encrypted_key');
        $encryptedKey = $encodedEncryptedKey === null ? null : Base64UrlSafe::decodeNoPadding($encodedEncryptedKey);
        $header = SerializationFields::array($data, 'header');

        return new JWE(
            $ciphertext,
            $iv,
            $tag,
            $aad,
            $sharedHeader,
            $sharedProtectedHeader,
            $encodedSharedProtectedHeader,
            [new Recipient($header, $encryptedKey)]
        );
    }

    private function checkData(?array $data): void
    {
        if ($data === null || ! isset($data['ciphertext']) || isset($data['recipients'])) {
            throw new UnrecognizedSerializationException('Unsupported input.');
        }
    }

    private function processHeaders(array $data, BoundedJsonDecoder $json): array
    {
        $encodedSharedProtectedHeader = SerializationFields::string($data, 'protected');
        $sharedProtectedHeader = $encodedSharedProtectedHeader === null || $encodedSharedProtectedHeader === '' ? [] : $json->decode(
            Base64UrlSafe::decodeNoPadding($encodedSharedProtectedHeader)
        );
        if (! is_array($sharedProtectedHeader)) {
            throw new InvalidSerializationException('Bad protected header.');
        }
        $sharedHeader = SerializationFields::array($data, 'unprotected');

        return [$encodedSharedProtectedHeader, $sharedProtectedHeader, $sharedHeader];
    }
}
