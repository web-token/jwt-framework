<?php

declare(strict_types=1);

namespace Jose\Tests\Bundle\JoseFramework\Services;

use Jose\Bundle\JoseFramework\Event\JWEBuiltFailureEvent;
use Jose\Bundle\JoseFramework\Event\JWEBuiltSuccessEvent;
use Jose\Bundle\JoseFramework\Event\JWEDecryptionFailureEvent;
use Jose\Bundle\JoseFramework\Event\JWEDecryptionSuccessEvent;
use Jose\Bundle\JoseFramework\Event\JWELoadingFailureEvent;
use Jose\Bundle\JoseFramework\Event\JWELoadingSuccessEvent;
use Jose\Bundle\JoseFramework\Services\EventDispatchingJWEBuilder;
use Jose\Bundle\JoseFramework\Services\EventDispatchingJWEDecrypter;
use Jose\Bundle\JoseFramework\Services\EventDispatchingJWELoader;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\Core\JWKSet;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A256CBCHS512;
use Jose\Component\Encryption\Algorithm\KeyEncryption\A256KW;
use Jose\Component\Encryption\JWE;
use Jose\Component\Encryption\JWEBuilder;
use Jose\Component\Encryption\JWEBuilderInterface;
use Jose\Component\Encryption\JWEDecrypter;
use Jose\Component\Encryption\JWELoader;
use Jose\Component\Encryption\Serializer\CompactSerializer;
use Jose\Component\Encryption\Serializer\JWESerializerManager;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Throwable;

/**
 * The event dispatching services of the bundle used to extend the services of the library. They are replaced by
 * decorators, which dispatch the same events without inheriting anything.
 *
 * @internal
 */
final class EventDispatchingJWEServicesTest extends TestCase
{
    private const array SHARED_PROTECTED_HEADER = [
        'alg' => 'A256KW',
        'enc' => 'A256CBC-HS512',
    ];

    #[Test]
    public function theBuilderDispatchesTheSuccessEventAndReturnsTheToken(): void
    {
        $dispatcher = new CollectingEventDispatcher();
        $builder = new EventDispatchingJWEBuilder($this->builder(), $dispatcher);

        $jwe = $builder
            ->withPayload('Hello World!')
            ->withSharedProtectedHeader(self::SHARED_PROTECTED_HEADER)
            ->addRecipient($this->key())
            ->build();

        $event = $dispatcher->lastEvent();
        static::assertInstanceOf(JWEBuiltSuccessEvent::class, $event);
        static::assertSame($jwe, $event->getJwe());
    }

    #[Test]
    public function theBuilderDispatchesTheFailureEventWithTheDataItWasGiven(): void
    {
        $dispatcher = new CollectingEventDispatcher();
        $key = $this->key();
        $keyEncryptionAlgorithms = $this->keyEncryptionAlgorithms();
        $builder = (new EventDispatchingJWEBuilder(new JWEBuilder(
            $keyEncryptionAlgorithms,
            $this->contentEncryptionAlgorithms()
        ), $dispatcher))
            ->withAAD('additional data')
            ->withSharedProtectedHeader(self::SHARED_PROTECTED_HEADER)
            ->withSharedHeader([
                'cty' => 'JWT',
            ])
            ->addRecipient($key);

        try {
            $builder->build();
            static::fail('The payload is not set: the build was expected to fail.');
        } catch (Throwable) {
        }

        $event = $dispatcher->lastEvent();
        static::assertInstanceOf(JWEBuiltFailureEvent::class, $event);
        static::assertNull($event->getPayload());
        static::assertSame('additional data', $event->getAad());
        static::assertSame(self::SHARED_PROTECTED_HEADER, $event->getSharedProtectedHeader());
        static::assertSame([
            'cty' => 'JWT',
        ], $event->getSharedHeader());
        static::assertSame([[
            'key' => $key,
            'header' => [],
            'key_encryption_algorithm' => $keyEncryptionAlgorithms->get('A256KW'),
        ]], $event->getRecipients());
    }

    /**
     * The "alg" parameter is read from the header of the recipient merged with the shared headers, the shared
     * protected header first, then the header of the recipient, then the shared unprotected header.
     *
     * @return iterable<string, array{array<string, mixed>, array<string, mixed>, array<string, mixed>, bool}>
     */
    public static function headersOfARecipient(): iterable
    {
        yield 'in the shared protected header' => [[
            'alg' => 'A256KW',
            'enc' => 'A256CBC-HS512',
        ], [], [], true];
        yield 'in the shared unprotected header' => [[
            'enc' => 'A256CBC-HS512',
        ], [
            'alg' => 'A256KW',
        ], [], true];
        yield 'in the header of the recipient' => [[
            'enc' => 'A256CBC-HS512',
        ], [], [
            'alg' => 'A256KW',
        ], true];
        yield 'in the header of the recipient, over the shared unprotected header' => [[
            'enc' => 'A256CBC-HS512',
        ], [
            'alg' => 'RSA-OAEP',
        ], [
            'alg' => 'A256KW',
        ], true];
        yield 'in the shared protected header, over the header of the recipient' => [[
            'alg' => 'A256KW',
            'enc' => 'A256CBC-HS512',
        ], [], [
            'alg' => 'RSA-OAEP',
        ], true];
        yield 'nowhere' => [[
            'enc' => 'A256CBC-HS512',
        ], [], [], false];
        yield 'unknown to the manager' => [[
            'alg' => 'RSA-OAEP',
            'enc' => 'A256CBC-HS512',
        ], [], [], false];
        yield 'not a string' => [[
            'alg' => 256,
            'enc' => 'A256CBC-HS512',
        ], [], [], false];
    }

    /**
     * @param array<string, mixed> $sharedProtectedHeader
     * @param array<string, mixed> $sharedHeader
     * @param array<string, mixed> $recipientHeader
     */
    #[Test]
    #[DataProvider('headersOfARecipient')]
    public function theFailureEventReportsTheKeyEncryptionAlgorithmOfARecipientWhenItIsSupported(
        array $sharedProtectedHeader,
        array $sharedHeader,
        array $recipientHeader,
        bool $reported
    ): void {
        $dispatcher = new CollectingEventDispatcher();
        $key = $this->key();
        $keyEncryptionAlgorithms = $this->keyEncryptionAlgorithms();
        $builder = (new EventDispatchingJWEBuilder(new JWEBuilder(
            $keyEncryptionAlgorithms,
            $this->contentEncryptionAlgorithms()
        ), $dispatcher))
            ->withSharedProtectedHeader($sharedProtectedHeader)
            ->withSharedHeader($sharedHeader)
            ->addRecipient($key, $recipientHeader);

        try {
            $builder->build();
            static::fail('The payload is not set: the build was expected to fail.');
        } catch (Throwable) {
        }

        $event = $dispatcher->lastEvent();
        static::assertInstanceOf(JWEBuiltFailureEvent::class, $event);
        $recipient = [
            'key' => $key,
            'header' => $recipientHeader,
        ];
        if ($reported) {
            $recipient['key_encryption_algorithm'] = $keyEncryptionAlgorithms->get('A256KW');
        }
        static::assertSame([$recipient], $event->getRecipients());
    }

    #[Test]
    public function theFailureEventReadsTheSharedHeadersSetAfterTheRecipient(): void
    {
        $dispatcher = new CollectingEventDispatcher();
        $key = $this->key();
        $keyEncryptionAlgorithms = $this->keyEncryptionAlgorithms();
        $builder = (new EventDispatchingJWEBuilder(new JWEBuilder(
            $keyEncryptionAlgorithms,
            $this->contentEncryptionAlgorithms()
        ), $dispatcher))
            ->addRecipient($key)
            ->withSharedProtectedHeader(self::SHARED_PROTECTED_HEADER);

        try {
            $builder->build();
            static::fail('The payload is not set: the build was expected to fail.');
        } catch (Throwable) {
        }

        $event = $dispatcher->lastEvent();
        static::assertInstanceOf(JWEBuiltFailureEvent::class, $event);
        static::assertSame([[
            'key' => $key,
            'header' => [],
            'key_encryption_algorithm' => $keyEncryptionAlgorithms->get('A256KW'),
        ]], $event->getRecipients());
    }

    #[Test]
    public function theFailureEventLeavesOutAnAlgorithmThatIsNotAKeyEncryptionAlgorithm(): void
    {
        $dispatcher = new CollectingEventDispatcher();
        $key = $this->key();
        $decorated = static::createStub(JWEBuilderInterface::class);
        $decorated->method('getKeyEncryptionAlgorithmManager')
            ->willReturn($this->contentEncryptionAlgorithms());
        $decorated->method('addRecipient')
            ->willReturnSelf();
        $decorated->method('build')
            ->willThrowException(new RuntimeException('The build failed.'));
        $builder = (new EventDispatchingJWEBuilder($decorated, $dispatcher))
            ->addRecipient($key, [
                'alg' => 'A256CBC-HS512',
            ]);

        try {
            $builder->build();
            static::fail('The decorated builder fails: the build was expected to fail.');
        } catch (RuntimeException) {
        }

        $event = $dispatcher->lastEvent();
        static::assertInstanceOf(JWEBuiltFailureEvent::class, $event);
        static::assertSame([[
            'key' => $key,
            'header' => [
                'alg' => 'A256CBC-HS512',
            ],
        ]], $event->getRecipients());
    }

    #[Test]
    public function theBuilderForgetsTheAdditionalAuthenticatedDataOnceItIsUnset(): void
    {
        $dispatcher = new CollectingEventDispatcher();
        $builder = (new EventDispatchingJWEBuilder($this->builder(), $dispatcher))
            ->withAAD('additional data')
            ->withAAD(null);

        try {
            $builder->build();
            static::fail('The payload is not set: the build was expected to fail.');
        } catch (Throwable) {
        }

        $event = $dispatcher->lastEvent();
        static::assertInstanceOf(JWEBuiltFailureEvent::class, $event);
        static::assertNull($event->getAad());
    }

    #[Test]
    public function theDecrypterDispatchesTheSuccessAndTheFailureEvents(): void
    {
        $dispatcher = new CollectingEventDispatcher();
        $decrypter = new EventDispatchingJWEDecrypter(new JWEDecrypter($this->keyEncryptionAlgorithms(), $this->contentEncryptionAlgorithms()), $dispatcher);

        static::assertTrue($decrypter->decrypt($this->token(), $this->key(), 0)->isDecrypted());
        static::assertInstanceOf(JWEDecryptionSuccessEvent::class, $dispatcher->lastEvent());

        static::assertFalse($decrypter->decrypt($this->token(), $this->otherKey(), 0)->isDecrypted());
        static::assertInstanceOf(JWEDecryptionFailureEvent::class, $dispatcher->lastEvent());
    }

    #[Test]
    public function theDecrypterForwardsTheCallableUsedToObserveTheDiscardedKeys(): void
    {
        $dispatcher = new CollectingEventDispatcher();
        $decrypter = new EventDispatchingJWEDecrypter(new JWEDecrypter($this->keyEncryptionAlgorithms(), $this->contentEncryptionAlgorithms()), $dispatcher);
        $errors = [];

        $decrypter->decrypt(
            $this->token(),
            new JWKSet([$this->unusableKey()]),
            0,
            null,
            static function (Throwable $throwable) use (&$errors): void {
                $errors[] = $throwable;
            }
        );

        static::assertCount(1, $errors);
    }

    #[Test]
    public function theLoaderDispatchesTheSuccessAndTheFailureEvents(): void
    {
        $dispatcher = new CollectingEventDispatcher();
        $loader = new EventDispatchingJWELoader(
            new JWELoader(new JWESerializerManager([new CompactSerializer()]), new JWEDecrypter(
                $this->keyEncryptionAlgorithms(),
                $this->contentEncryptionAlgorithms()
            ), null),
            $dispatcher
        );
        $token = (new CompactSerializer())->serialize($this->token(), 0);

        $jwe = $loader->loadAndDecrypt($token, new JWKSet([$this->key()]))
            ->getJwe();
        static::assertSame('Hello World!', $jwe->getPayload());
        static::assertInstanceOf(JWELoadingSuccessEvent::class, $dispatcher->lastEvent());

        try {
            $loader->loadAndDecrypt($token, new JWKSet([$this->otherKey()]));
            static::fail('The key set cannot decrypt the token: the load was expected to fail.');
        } catch (Throwable) {
        }
        static::assertInstanceOf(JWELoadingFailureEvent::class, $dispatcher->lastEvent());
    }

    private function keyEncryptionAlgorithms(): AlgorithmManager
    {
        return new AlgorithmManager([new A256KW()]);
    }

    private function contentEncryptionAlgorithms(): AlgorithmManager
    {
        return new AlgorithmManager([new A256CBCHS512()]);
    }

    private function builder(): JWEBuilder
    {
        return new JWEBuilder($this->keyEncryptionAlgorithms(), $this->contentEncryptionAlgorithms());
    }

    private function key(): JWK
    {
        return new JWK([
            'kty' => 'oct',
            'k' => '3pWc2vAZpHoV7XmCT-z2hWhdQquwQwW5a3XTojbf87c',
        ]);
    }

    private function otherKey(): JWK
    {
        return new JWK([
            'kty' => 'oct',
            'k' => 'dzI6nbW4OcNF-AtfxGAmuyz7IpHRudBI0WgGjZWgaRI',
        ]);
    }

    private function unusableKey(): JWK
    {
        return new JWK([
            'kty' => 'oct',
            'k' => '3pWc2vAZpHoV7XmCT-z2hWhdQquwQwW5a3XTojbf87c',
            'use' => 'sig',
        ]);
    }

    private function token(): JWE
    {
        return $this->builder()
            ->withPayload('Hello World!')
            ->withSharedProtectedHeader(self::SHARED_PROTECTED_HEADER)
            ->addRecipient($this->key())
            ->build();
    }
}
