<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Encryption;

use Jose\Component\Core\Util\RSAKey;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A128CBCHS256;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A128GCM;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A192CBCHS384;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A192GCM;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A256CBCHS512;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A256GCM;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Rsa15\KeyEncryption\RSA15;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function mb_strlen;

/**
 * @internal
 */
final class RSA15ImplicitRejectionTest extends TestCase
{
    #[Test]
    public function validRoundTripStillWorks(): void
    {
        $jwk = (new JWKFactory())->rsa(2048, [
            'alg' => 'RSA1_5',
            'use' => 'enc',
        ]);
        $algorithm = new RSA15();
        $cek = random_bytes(16);
        $header = [
            'alg' => 'RSA1_5',
            'enc' => 'A128GCM',
        ];

        $encrypted = $algorithm->encryptKey($jwk, $cek, $header)->getKey();
        $decrypted = $algorithm->decryptKey($jwk, $encrypted, $header, 128);

        static::assertSame($cek, $decrypted);
    }

    #[Test]
    public function malformedCiphertextDoesNotThrowAndReturnsExpectedLength(): void
    {
        $jwk = (new JWKFactory())->rsa(2048, [
            'alg' => 'RSA1_5',
            'use' => 'enc',
        ]);
        $algorithm = new RSA15();
        $key = RSAKey::createFromJWK($jwk);
        $garbage = "\x00" . random_bytes($key->getModulusLength() - 1);
        $header = [
            'alg' => 'RSA1_5',
            'enc' => 'A128GCM',
        ];

        $result = $algorithm->decryptKey($jwk, $garbage, $header, 128);

        static::assertSame(16, mb_strlen($result, '8bit'));
    }

    #[Test]
    public function implicitRejectionReturnsAKeyOfTheSizeExpectedByTheContentEncryptionAlgorithm(): void
    {
        $jwk = (new JWKFactory())->rsa(2048, [
            'alg' => 'RSA1_5',
            'use' => 'enc',
        ]);
        $algorithm = new RSA15();
        $key = RSAKey::createFromJWK($jwk);
        $garbage = "\x00" . random_bytes($key->getModulusLength() - 1);

        foreach ([
            [new A128GCM(), 16],
            [new A192GCM(), 24],
            [new A256GCM(), 32],
            [new A128CBCHS256(), 32],
            [new A192CBCHS384(), 48],
            [new A256CBCHS512(), 64],
        ] as [$contentEncryptionAlgorithm, $expected]) {
            $result = $algorithm->decryptKey($jwk, $garbage, [
                'alg' => 'RSA1_5',
                'enc' => $contentEncryptionAlgorithm->name(),
            ], $contentEncryptionAlgorithm->getCEKSize());
            static::assertSame($expected, mb_strlen($result, '8bit'), $contentEncryptionAlgorithm->name());
        }
    }
}
