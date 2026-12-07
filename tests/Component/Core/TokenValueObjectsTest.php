<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Core;

use Jose\Component\Core\Exception\InvalidArgumentException;
use Jose\Component\Encryption\JWE;
use Jose\Component\Encryption\Recipient;
use Jose\Component\Signature\JWS;
use Jose\Component\Signature\Signature;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use ReflectionClass;
use ReflectionMethod;
use function method_exists;

/**
 * The two tokens and the signature are final and readonly: every part of them is given to the constructor, including
 * the signatures of a JWS and the decrypted payload of a JWE, and nothing can change them afterwards.
 *
 * @internal
 */
final class TokenValueObjectsTest extends TestCase
{
    /**
     * @param class-string $class
     */
    #[Test]
    #[DataProvider('valueObjects')]
    public function theValueObjectIsFinalAndReadonly(string $class): void
    {
        $reflection = new ReflectionClass($class);

        static::assertTrue($reflection->isFinal());
        static::assertTrue($reflection->isReadOnly());
    }

    /**
     * @return iterable<string, array{class-string}>
     */
    public static function valueObjects(): iterable
    {
        yield 'JWS' => [JWS::class];
        yield 'JWE' => [JWE::class];
        yield 'Signature' => [Signature::class];
    }

    #[Test]
    #[DataProvider('removedMutators')]
    public function theMutatorIsNotPartOfTheApi(string $class, string $method): void
    {
        static::assertFalse(method_exists($class, $method));
    }

    /**
     * @return iterable<string, array{class-string, string}>
     */
    public static function removedMutators(): iterable
    {
        yield 'JWS::addSignature()' => [JWS::class, 'addSignature'];
        yield 'JWE::withPayload()' => [JWE::class, 'withPayload'];
    }

    #[Test]
    public function aJwsIsBuiltWithItsSignatures(): void
    {
        $first = new Signature('first', [
            'alg' => 'HS256',
        ], 'eyJhbGciOiJIUzI1NiJ9', []);
        $second = new Signature('second', [], null, [
            'alg' => 'HS256',
        ]);

        $jws = new JWS('payload', 'cGF5bG9hZA', false, [$first, $second]);

        static::assertSame([$first, $second], $jws->getSignatures());
        static::assertSame(2, $jws->countSignatures());
        static::assertSame($second, $jws->getSignature(1));
    }

    #[Test]
    public function splittingAJwsKeepsEachSignatureWithThePayload(): void
    {
        $first = new Signature('first', [], null, []);
        $second = new Signature('second', [], null, []);
        $jws = new JWS('payload', 'cGF5bG9hZA', false, [$first, $second]);

        $split = $jws->split();

        static::assertCount(2, $split);
        static::assertSame([$first], $split[0]->getSignatures());
        static::assertSame([$second], $split[1]->getSignatures());
        static::assertSame('payload', $split[1]->getPayload());
        static::assertSame('cGF5bG9hZA', $split[1]->getEncodedPayload());
    }

    #[Test]
    public function aJwsRefusesASignatureOfAnotherType(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The signatures must be a list of Signature objects.');

        new JWS('payload', 'cGF5bG9hZA', false, ['signature']);
    }

    #[Test]
    public function aJweIsBuiltWithItsDecryptedPayload(): void
    {
        $recipient = new Recipient([], 'encrypted key');

        $jwe = new JWE('ciphertext', 'iv', 'tag', 'aad', [
            'kid' => 'key',
        ], [
            'alg' => 'A128KW',
        ], 'eyJhbGciOiJBMTI4S1cifQ', [$recipient], 'payload');

        static::assertSame('payload', $jwe->getPayload());
        static::assertSame('ciphertext', $jwe->getCiphertext());
        static::assertSame([$recipient], $jwe->getRecipients());
    }

    #[Test]
    public function aJweWithoutPayloadIsNotDecrypted(): void
    {
        static::assertNull((new JWE('ciphertext', 'iv', 'tag'))->getPayload());
    }

    #[Test]
    #[DataProvider('jweStringParts')]
    public function theMandatoryPartsOfAJweAreStrings(string $method): void
    {
        static::assertSame('string', (string) (new ReflectionMethod(JWE::class, $method))->getReturnType());
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function jweStringParts(): iterable
    {
        yield 'IV' => ['getIV'];
        yield 'tag' => ['getTag'];
    }

    #[Test]
    public function aProtectedHeaderWithoutItsEncodedFormIsRefused(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(
            'A protected header cannot be given without its encoded form: a signature that does not cover an encoded protected header has no protected header.'
        );

        new Signature('signature', [
            'alg' => 'HS256',
        ], null, []);
    }

    #[Test]
    public function aSignatureKeepsTheProtectedHeaderItCovers(): void
    {
        $signature = new Signature('signature', [
            'alg' => 'HS256',
        ], 'eyJhbGciOiJIUzI1NiJ9', [
            'kid' => 'key',
        ]);

        static::assertSame([
            'alg' => 'HS256',
        ], $signature->getProtectedHeader());
        static::assertSame('eyJhbGciOiJIUzI1NiJ9', $signature->getEncodedProtectedHeader());
        static::assertSame([
            'kid' => 'key',
        ], $signature->getHeader());
    }

    #[Test]
    public function aSignatureWithoutProtectedHeaderIsAccepted(): void
    {
        $signature = new Signature('signature', [], null, [
            'alg' => 'HS256',
        ]);

        static::assertSame([], $signature->getProtectedHeader());
        static::assertNull($signature->getEncodedProtectedHeader());
    }
}
