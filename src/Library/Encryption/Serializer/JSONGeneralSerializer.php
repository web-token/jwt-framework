<?php

declare(strict_types=1);

namespace Jose\Component\Encryption\Serializer;

use Jose\Component\Core\Exception\InvalidSerializationException;
use Jose\Component\Core\Exception\JsonBoundExceededException;
use Jose\Component\Core\Exception\LogicException;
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

final readonly class JSONGeneralSerializer implements JWESerializer
{
    public const NAME = 'jwe_json_general';

    #[Override]
    public function displayName(): string
    {
        return 'JWE JSON General';
    }

    #[Override]
    public function name(): string
    {
        return self::NAME;
    }

    #[Override]
    public function serialize(JWE $jwe, ?int $recipientIndex = null): string
    {
        if ($jwe->countRecipients() === 0) {
            throw new LogicException('No recipient.');
        }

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
        $data['recipients'] = [];
        foreach ($jwe->getRecipients() as $recipient) {
            $temp = [];
            if (count($recipient->getHeader()) !== 0) {
                $temp['header'] = $recipient->getHeader();
            }
            if ($recipient->getEncryptedKey() !== null) {
                $temp['encrypted_key'] = Base64UrlSafe::encodeUnpadded($recipient->getEncryptedKey());
            }
            $data['recipients'][] = $temp;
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
        $recipients = [];
        if (! is_array($data['recipients'])) {
            throw new InvalidSerializationException('The member "recipients" must be an array.');
        }
        foreach ($data['recipients'] as $recipient) {
            if (! is_array($recipient)) {
                throw new InvalidSerializationException('Each recipient must be a JSON object.');
            }
            [$encryptedKey, $header] = $this->processRecipient($recipient);
            $recipients[] = new Recipient($header, $encryptedKey);
        }

        $jwe = new JWE(
            $ciphertext,
            $iv,
            $tag,
            $aad,
            $sharedHeader,
            $sharedProtectedHeader,
            $encodedSharedProtectedHeader,
            $recipients
        );
        $this->checkSharedHeaderParameters($jwe);

        return $jwe;
    }

    /**
     * The parameters of the shared headers are decoded once, then checked and merged again for each recipient: they
     * count once per recipient against the bound of the JSON decoder.
     */
    private function checkSharedHeaderParameters(JWE $jwe): void
    {
        $sharedParameters = count($jwe->getSharedProtectedHeader()) + count($jwe->getSharedHeader());
        if ($sharedParameters * $jwe->countRecipients() > BoundedJsonDecoder::MAX_VALUES) {
            throw new JsonBoundExceededException(
                'The shared headers of the token hold too many parameters for its number of recipients.'
            );
        }
    }

    private function checkData(?array $data): void
    {
        if ($data === null || ! isset($data['ciphertext']) || ! isset($data['recipients'])) {
            throw new UnrecognizedSerializationException('Unsupported input.');
        }
    }

    private function processRecipient(array $recipient): array
    {
        $encodedEncryptedKey = SerializationFields::string($recipient, 'encrypted_key');
        $encryptedKey = $encodedEncryptedKey === null ? null : Base64UrlSafe::decodeNoPadding($encodedEncryptedKey);
        $header = SerializationFields::array($recipient, 'header');

        return [$encryptedKey, $header];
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
