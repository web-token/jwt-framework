<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Encryption;

use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\Core\Util\RSAKey;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A128GCM;
use Jose\Component\Encryption\JWEBuilder;
use Jose\Component\Encryption\JWEDecrypter;
use Jose\Component\Encryption\Serializer\CompactSerializer;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Rsa15\KeyEncryption\RSA15;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function mb_strlen;

/**
 * The size of the key expected by the content encryption algorithm is the fourth argument of decryptKey(). RSA1_5
 * relies on it for its implicit rejection, whatever the "enc" header parameter says.
 *
 * @internal
 */
final class RSA15ExpectedCekSizeTest extends TestCase
{
    #[Test]
    public function theCekIsDecryptedWhenItHasTheExpectedSize(): void
    {
        $jwk = $this->createKey();
        $algorithm = new RSA15();
        $cek = random_bytes(16);
        $header = [
            'alg' => 'RSA1_5',
            'enc' => 'A128GCM',
        ];
        $encrypted = $algorithm->encryptKey($jwk, $cek, $header)->getKey();

        static::assertSame($cek, $algorithm->decryptKey($jwk, $encrypted, $header, 128));
    }

    #[Test]
    public function aCekOfAnotherSizeIsImplicitlyRejected(): void
    {
        $jwk = $this->createKey();
        $algorithm = new RSA15();
        $cek = random_bytes(16);
        $header = [
            'alg' => 'RSA1_5',
            'enc' => 'A256GCM',
        ];
        $encrypted = $algorithm->encryptKey($jwk, $cek, $header)->getKey();

        $result = $algorithm->decryptKey($jwk, $encrypted, $header, 256);

        static::assertSame(32, mb_strlen($result, '8bit'));
        static::assertNotSame($cek, $result);
    }

    #[Test]
    public function theProvidedCekSizeIsUsedForTheImplicitRejection(): void
    {
        $jwk = $this->createKey();
        $algorithm = new RSA15();
        $key = RSAKey::createFromJWK($jwk);
        $garbage = "\x00" . random_bytes($key->getModulusLength() - 1);
        $header = [
            'alg' => 'RSA1_5',
            'enc' => 'FOO-256',
        ];

        $result = $algorithm->decryptKey($jwk, $garbage, $header, 256);

        static::assertSame(32, mb_strlen($result, '8bit'));
    }

    #[Test]
    public function theJweDecrypterProvidesTheExpectedCekSize(): void
    {
        $jwk = $this->createKey();
        $keyEncryptionAlgorithms = new AlgorithmManager([new RSA15()]);
        $contentEncryptionAlgorithms = new AlgorithmManager([new A128GCM()]);
        $token = $this->createToken($keyEncryptionAlgorithms, $contentEncryptionAlgorithms, $jwk);

        $jwe = (new CompactSerializer())->unserialize($token);
        $decrypter = new JWEDecrypter($keyEncryptionAlgorithms, $contentEncryptionAlgorithms);

        $result = $decrypter->decrypt($jwe, $jwk, 0);
        static::assertTrue($result->isDecrypted());
        static::assertSame('Live long and prosper.', $result->getJwe()->getPayload());
    }

    private function createKey(): JWK
    {
        return (new JWKFactory())->rsa(2048, [
            'alg' => 'RSA1_5',
            'use' => 'enc',
        ]);
    }

    private function createToken(
        AlgorithmManager $keyEncryptionAlgorithms,
        AlgorithmManager $contentEncryptionAlgorithms,
        JWK $jwk
    ): string {
        $jwe = (new JWEBuilder($keyEncryptionAlgorithms, $contentEncryptionAlgorithms))
            ->withPayload('Live long and prosper.')
            ->withSharedProtectedHeader([
                'alg' => 'RSA1_5',
                'enc' => 'A128GCM',
            ])
            ->addRecipient($jwk)
            ->build();

        return (new CompactSerializer())->serialize($jwe, 0);
    }
}
