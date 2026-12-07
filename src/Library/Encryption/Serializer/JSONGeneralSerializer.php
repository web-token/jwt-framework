<?php

declare(strict_types=1);

namespace Jose\Component\Encryption\Serializer;

use Jose\Component\Core\Exception\JsonBoundExceededException;
use Jose\Component\Core\Exception\LogicException;
use Jose\Component\Core\Exception\UnrecognizedSerializationException;
use Jose\Component\Core\Util\Base64UrlSafe;
use Jose\Component\Core\Util\BoundedJsonDecoder;
use Jose\Component\Core\Util\JsonConverter;
use Jose\Component\Encryption\JWE;
use Jose\Component\Encryption\Recipient;
use Override;
use function array_key_exists;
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

    /**
     * The "iv" and "tag" members are absent when the IV or the tag is the empty octet sequence (RFC 7516 section
     * 7.2.1), as in the Integrated Encryption of draft-ietf-jose-hpke-encrypt.
     */
    #[Override]
    public function serialize(JWE $jwe, ?int $recipientIndex = null): string
    {
        if ($jwe->countRecipients() === 0) {
            throw new LogicException('No recipient.');
        }

        $data = [
            'ciphertext' => Base64UrlSafe::encodeUnpadded($jwe->getCiphertext() ?? ''),
        ];
        $iv = $jwe->getIV() ?? '';
        if ($iv !== '') {
            $data['iv'] = Base64UrlSafe::encodeUnpadded($iv);
        }
        $tag = $jwe->getTag() ?? '';
        if ($tag !== '') {
            $data['tag'] = Base64UrlSafe::encodeUnpadded($tag);
        }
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

    /**
     * An absent "iv" or "tag" member is the empty octet sequence (RFC 7516 section 7.2.1).
     */
    #[Override]
    public function unserialize(string $input): JWE
    {
        $json = new BoundedJsonDecoder();
        $data = $json->decodeSerialization($input);
        if (! is_array($data)) {
            throw new UnrecognizedSerializationException('Unsupported input.');
        }
        $this->checkData($data);

        $ciphertext = Base64UrlSafe::decodeNoPadding($data['ciphertext']);
        $iv = array_key_exists('iv', $data) ? Base64UrlSafe::decodeNoPadding($data['iv']) : '';
        $tag = array_key_exists('tag', $data) ? Base64UrlSafe::decodeNoPadding($data['tag']) : '';
        $aad = array_key_exists('aad', $data) ? Base64UrlSafe::decodeNoPadding($data['aad']) : null;
        [$encodedSharedProtectedHeader, $sharedProtectedHeader, $sharedHeader] = $this->processHeaders($data, $json);
        $recipients = [];
        foreach ($data['recipients'] as $recipient) {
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
        $encryptedKey = array_key_exists('encrypted_key', $recipient) ? Base64UrlSafe::decodeNoPadding(
            $recipient['encrypted_key']
        ) : null;
        $header = array_key_exists('header', $recipient) ? $recipient['header'] : [];

        return [$encryptedKey, $header];
    }

    private function processHeaders(array $data, BoundedJsonDecoder $json): array
    {
        $encodedSharedProtectedHeader = array_key_exists('protected', $data) ? $data['protected'] : null;
        $sharedProtectedHeader = $encodedSharedProtectedHeader ? $json->decode(
            Base64UrlSafe::decodeNoPadding($encodedSharedProtectedHeader)
        ) : [];
        $sharedHeader = array_key_exists('unprotected', $data) ? $data['unprotected'] : [];

        return [$encodedSharedProtectedHeader, $sharedProtectedHeader, $sharedHeader];
    }
}
