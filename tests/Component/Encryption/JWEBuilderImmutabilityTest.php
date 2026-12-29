<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Encryption;

use Jose\Component\Core\JWK;
use PHPUnit\Framework\Attributes\Test;

/**
 * The builder is a shared service that accumulates no state: the methods that set a header, the payload or
 * add a recipient return a new object, the key and content encryption algorithms are resolved by build()
 * from the complete header of each recipient and the order of the calls is therefore irrelevant.
 *
 * @internal
 */
final class JWEBuilderImmutabilityTest extends EncryptionTestCase
{
    private const string PAYLOAD = 'Live long and prosper.';

    #[Test]
    public function theRecipientCanBeAddedBeforeTheSharedProtectedHeader(): void
    {
        $jwe = $this->getJWEBuilderFactory()
            ->create(['A128KW', 'A128CBC-HS256'])
            ->withPayload(self::PAYLOAD)
            ->addRecipient($this->getKey())
            ->withSharedProtectedHeader([
                'alg' => 'A128KW',
                'enc' => 'A128CBC-HS256',
            ])
            ->build();

        $decryption = $this->getJWEDecrypterFactory()
            ->create(['A128KW', 'A128CBC-HS256'])->decrypt($jwe, $this->getKey(), 0);
        static::assertTrue($decryption->isDecrypted());
        $jwe = $decryption->getJwe();
        static::assertSame(self::PAYLOAD, $jwe->getPayload());
    }

    #[Test]
    public function theAccumulationMethodsDoNotModifyTheReceiver(): void
    {
        $jweBuilder = $this->getJWEBuilderFactory()
            ->create(['A128KW', 'A128CBC-HS256']);

        $jweBuilder->withPayload(self::PAYLOAD)
            ->withSharedProtectedHeader([
                'alg' => 'A128KW',
                'enc' => 'A128CBC-HS256',
                'cty' => 'text/plain',
            ])
            ->withAAD('foo')
            ->addRecipient($this->getKey());

        $jwe = $jweBuilder->withPayload('Another payload.')
            ->withSharedProtectedHeader([
                'alg' => 'A128KW',
                'enc' => 'A128CBC-HS256',
            ])
            ->addRecipient($this->getKey())
            ->build();

        static::assertCount(1, $jwe->getRecipients());
        static::assertNull($jwe->getAAD());
        static::assertFalse($jwe->hasSharedProtectedHeaderParameter('cty'));
        $decryption = $this->getJWEDecrypterFactory()
            ->create(['A128KW', 'A128CBC-HS256'])->decrypt($jwe, $this->getKey(), 0);
        static::assertTrue($decryption->isDecrypted());
        $jwe = $decryption->getJwe();
        static::assertSame('Another payload.', $jwe->getPayload());
    }

    private function getKey(): JWK
    {
        return new JWK([
            'kty' => 'oct',
            'k' => 'GawgguFyGrWKav7AX4VKUg',
        ]);
    }
}
