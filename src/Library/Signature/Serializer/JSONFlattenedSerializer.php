<?php

declare(strict_types=1);

namespace Jose\Component\Signature\Serializer;

use Jose\Component\Core\Exception\InvalidSerializationException;
use Jose\Component\Core\Exception\UnrecognizedSerializationException;
use Jose\Component\Core\Util\Base64UrlSafe;
use Jose\Component\Core\Util\BoundedJsonDecoder;
use Jose\Component\Core\Util\JsonConverter;
use Jose\Component\Core\Util\SerializationFields;
use Jose\Component\Signature\JWS;
use Jose\Component\Signature\Signature;
use Override;
use SensitiveParameter;
use function count;
use function is_array;

final readonly class JSONFlattenedSerializer extends Serializer
{
    public const string NAME = 'jws_json_flattened';

    #[Override]
    public function displayName(): string
    {
        return 'JWS JSON Flattened';
    }

    #[Override]
    public function name(): string
    {
        return self::NAME;
    }

    #[Override]
    public function serialize(JWS $jws, ?int $signatureIndex = null): string
    {
        $signatureIndex ??= 0;
        $signature = $jws->getSignature($signatureIndex);

        $data = [];
        $encodedPayload = $jws->getEncodedPayload();
        if ($encodedPayload !== null) {
            $data['payload'] = $encodedPayload;
        }
        $encodedProtectedHeader = $signature->getEncodedProtectedHeader();
        if ($encodedProtectedHeader !== null && $encodedProtectedHeader !== '') {
            $data['protected'] = $encodedProtectedHeader;
        }
        $header = $signature->getHeader();
        if (count($header) !== 0) {
            $data['header'] = $header;
        }
        $data['signature'] = Base64UrlSafe::encodeUnpadded($signature->getSignature());

        return JsonConverter::encode($data);
    }

    #[Override]
    public function unserialize(#[SensitiveParameter] string $input): JWS
    {
        $json = new BoundedJsonDecoder();
        $data = $json->decodeSerialization($input);
        if (! is_array($data) || ! isset($data['signature'])) {
            throw new UnrecognizedSerializationException('Unsupported input.');
        }
        $signature = Base64UrlSafe::decodeNoPadding(SerializationFields::requiredString($data, 'signature'));

        $encodedProtectedHeader = SerializationFields::string($data, 'protected');
        if ($encodedProtectedHeader !== null) {
            $protectedHeader = $json->decode(Base64UrlSafe::decodeNoPadding($encodedProtectedHeader));
            if (! is_array($protectedHeader)) {
                throw new InvalidSerializationException('Bad protected header.');
            }
        } else {
            $protectedHeader = [];
        }
        if (isset($data['header'])) {
            if (! is_array($data['header'])) {
                throw new InvalidSerializationException('Bad header.');
            }
            $header = $data['header'];
        } else {
            $header = [];
        }

        $encodedPayload = SerializationFields::string($data, 'payload');
        if ($encodedPayload !== null) {
            $payload = $this->isPayloadEncoded($protectedHeader) ? Base64UrlSafe::decodeNoPadding(
                $encodedPayload
            ) : $encodedPayload;
        } else {
            $payload = null;
        }

        return new JWS($payload, $encodedPayload, $encodedPayload === null, [
            new Signature($signature, $protectedHeader, $encodedProtectedHeader, $header),
        ]);
    }
}
