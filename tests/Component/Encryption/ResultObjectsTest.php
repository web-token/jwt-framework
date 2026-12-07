<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Encryption;

use Jose\Component\Core\JWK;
use Jose\Component\Core\JWKSet;
use Jose\Component\Encryption\JWE;
use Jose\Component\Encryption\JWEDecrypter;
use Jose\Component\Encryption\JWELoader;
use Jose\Component\KeyManagement\JWKFactory;
use PHPUnit\Framework\Attributes\Test;
use Throwable;
use function count;

/**
 * The decrypter, the loader and the serializer manager return result objects instead of populating variables of the
 * caller.
 *
 * @internal
 */
final class ResultObjectsTest extends EncryptionTestCase
{
    private ?JWK $key = null;

    private ?JWK $wrongKey = null;

    #[Test]
    public function theDecrypterReturnsTheDecryptedTokenAndTheKey(): void
    {
        $jwe = $this->createJWE();
        $result = $this->getDecrypter()
            ->decrypt($jwe, $this->getKeySet(), 0);

        static::assertTrue($result->isDecrypted());
        static::assertSame(0, $result->getRecipientIndex());
        static::assertSame('Live long and prosper.', $result->getJwe()->getPayload());
        static::assertSame($this->getKey()->all(), $result->getKey()?->all());
    }

    #[Test]
    public function theDecrypterLeavesTheGivenTokenUntouched(): void
    {
        $jwe = $this->createJWE();
        $this->getDecrypter()
            ->decrypt($jwe, $this->getKeySet(), 0);

        static::assertNull($jwe->getPayload());
    }

    #[Test]
    public function theDecrypterAcceptsASingleKey(): void
    {
        $result = $this->getDecrypter()
            ->decrypt($this->createJWE(), $this->getKey(), 0);

        static::assertTrue($result->isDecrypted());
        static::assertSame('Live long and prosper.', $result->getJwe()->getPayload());
    }

    #[Test]
    public function theDecrypterReportsAFailureWithoutAnyKey(): void
    {
        $jwe = $this->createJWE();
        $errors = [];
        $result = $this->getDecrypter()
            ->decrypt($jwe, new JWKSet([$this->getWrongKey()]), 0, null, static function (
                Throwable $throwable
            ) use (&$errors): void {
                $errors[] = $throwable->getMessage();
            });

        static::assertFalse($result->isDecrypted());
        static::assertNull($result->getKey());
        static::assertNull($result->getJwe()->getPayload());
        static::assertGreaterThan(0, count($errors));
    }

    #[Test]
    public function theLoaderReturnsTheIndexOfTheDecryptedRecipient(): void
    {
        $result = $this->getLoader()
            ->loadAndDecrypt($this->createToken(), $this->getKeySet());

        static::assertSame('Live long and prosper.', $result->getJwe()->getPayload());
        static::assertSame(0, $result->getRecipientIndex());
        static::assertSame($this->getKey()->all(), $result->getKey()?->all());
    }

    #[Test]
    public function theLoaderAcceptsASingleKey(): void
    {
        $result = $this->getLoader()
            ->loadAndDecrypt($this->createToken(), $this->getKey());

        static::assertSame('Live long and prosper.', $result->getJwe()->getPayload());
    }

    #[Test]
    public function theSerializerManagerReturnsTheNameOfTheSerializer(): void
    {
        $result = $this->getJWESerializerManager()
            ->unserializeToken($this->createToken());

        static::assertSame('jwe_compact', $result->getSerializerName());
        static::assertSame(1, $result->getJwe()->countRecipients());
    }

    private function getDecrypter(): JWEDecrypter
    {
        return $this->getJWEDecrypterFactory()
            ->create(['A256KW', 'A256GCM']);
    }

    private function getLoader(): JWELoader
    {
        return $this->getJWELoaderFactory()
            ->create(['jwe_compact'], ['A256KW', 'A256GCM']);
    }

    private function getKey(): JWK
    {
        $this->key ??= (new JWKFactory())->oct(256, [
            'alg' => 'A256KW',
            'use' => 'enc',
        ]);

        return $this->key;
    }

    private function getWrongKey(): JWK
    {
        $this->wrongKey ??= (new JWKFactory())->oct(256, [
            'alg' => 'A256KW',
            'use' => 'enc',
        ]);

        return $this->wrongKey;
    }

    private function getKeySet(): JWKSet
    {
        return new JWKSet([$this->getWrongKey(), $this->getKey()]);
    }

    private function createJWE(): JWE
    {
        return $this->getJWEBuilderFactory()
            ->create(['A256KW', 'A256GCM'])
            ->create()
            ->withPayload('Live long and prosper.')
            ->withSharedProtectedHeader([
                'alg' => 'A256KW',
                'enc' => 'A256GCM',
            ])
            ->addRecipient($this->getKey())
            ->build();
    }

    private function createToken(): string
    {
        return $this->getJWESerializerManager()
            ->serialize('jwe_compact', $this->createJWE(), 0);
    }
}
