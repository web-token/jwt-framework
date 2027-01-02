<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Signature;

use Jose\Component\Core\JWK;
use Jose\Component\Core\Util\Base64UrlSafe;
use Jose\Component\Signature\JWS;
use Jose\Component\Signature\Signature;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Random\Engine\Mt19937;
use Random\Randomizer;
use function chr;
use function getenv;
use function ord;
use function sprintf;
use function strlen;

/**
 * Round-trip properties of the JWS assembled by the builder and by the three serializers, over seeded random tokens.
 * A JWS is built with all its signatures at once: whatever the serialization, the token read back carries the same
 * payload and the same signatures, in the same order, and each of them still verifies, alone or after a split. A
 * failing case names its seed in the data set, so that it can be replayed.
 *
 * The number of cases per serialization defaults to 40 and can be raised with the PROPERTY_CASES environment variable.
 *
 * @internal
 */
final class JWSAssemblyPropertyTest extends SignatureTestCase
{
    private const array ALGORITHMS = ['HS256', 'HS384', 'HS512'];

    #[Test]
    #[DataProvider('seeds')]
    public function aJwsReadBackFromItsSerializationIsTheSameToken(string $serialization, int $seed): void
    {
        $randomizer = new Randomizer(new Mt19937($seed));
        $count = $serialization === 'jws_json_general' ? $randomizer->getInt(1, 4) : 1;
        $detached = $randomizer->getInt(0, 3) === 0;
        $payload = $randomizer->getBytes($randomizer->getInt(1, 64));

        $builder = $this->getJWSBuilderFactory()
            ->create(self::ALGORITHMS)
            ->withPayload($payload, $detached);
        $keys = [];
        for ($i = 0; $i < $count; ++$i) {
            $keys[$i] = $this->randomKey($randomizer);
            $builder = $builder->addSignature(
                $keys[$i],
                $this->randomProtectedHeader($randomizer),
                $serialization === 'jws_compact' ? [] : $this->randomHeader($randomizer)
            );
        }
        $jws = $builder->build();

        static::assertSame($count, $jws->countSignatures());
        $this->assertEverySignatureVerifies($jws, $keys, $detached ? $payload : null);

        $token = $this->getJWSSerializerManager()
            ->serialize($serialization, $jws, $serialization === 'jws_json_general' ? null : 0);
        $loaded = $this->getJWSSerializerManager()
            ->unserialize($token);

        static::assertSame($detached ? null : $payload, $loaded->getPayload());
        static::assertSame($jws->getEncodedPayload(), $loaded->getEncodedPayload());
        static::assertSame($detached, $loaded->isPayloadDetached());
        static::assertSame($count, $loaded->countSignatures());
        foreach ($jws->getSignatures() as $index => $signature) {
            $this->assertSameSignature($signature, $loaded->getSignature($index));
        }
        $this->assertEverySignatureVerifies($loaded, $keys, $detached ? $payload : null);
        static::assertSame(
            $token,
            $this->getJWSSerializerManager()
                ->serialize($serialization, $loaded, $serialization === 'jws_json_general' ? null : 0)
        );

        foreach ($loaded->split() as $index => $part) {
            static::assertSame(1, $part->countSignatures());
            $this->assertSameSignature($loaded->getSignature($index), $part->getSignature(0));
            static::assertTrue(
                $this->getJWSVerifierFactory()
                    ->create(self::ALGORITHMS)
                    ->verifyWithKey($part, $keys[$index], 0, $detached ? $payload : null)
            );
        }
    }

    #[Test]
    #[DataProvider('seeds')]
    public function aJwsWithAnAlteredSignatureDoesNotVerify(string $serialization, int $seed): void
    {
        $randomizer = new Randomizer(new Mt19937($seed));
        $key = $this->randomKey($randomizer);
        $jws = $this->getJWSBuilderFactory()
            ->create(self::ALGORITHMS)
            ->withPayload($randomizer->getBytes($randomizer->getInt(1, 64)))
            ->addSignature($key, $this->randomProtectedHeader($randomizer))
            ->build();
        $signature = $jws->getSignature(0);
        $bytes = $signature->getSignature();
        $position = $randomizer->getInt(0, strlen($bytes) - 1);
        $bytes[$position] = chr(ord($bytes[$position]) ^ (1 << $randomizer->getInt(0, 7)));
        $altered = new JWS($jws->getPayload(), $jws->getEncodedPayload(), false, [
            new Signature($bytes, $signature->getProtectedHeader(), $signature->getEncodedProtectedHeader(), []),
        ]);

        $loaded = $this->getJWSSerializerManager()
            ->unserialize(
                $this->getJWSSerializerManager()
                    ->serialize($serialization, $altered, $serialization === 'jws_json_general' ? null : 0)
            );

        static::assertFalse(
            $this->getJWSVerifierFactory()
                ->create(self::ALGORITHMS)
                ->verifyWithKey($loaded, $key, 0)
        );
    }

    /**
     * @return iterable<string, array{string, int}>
     */
    public static function seeds(): iterable
    {
        $cases = (int) (getenv('PROPERTY_CASES') ?: 40);
        foreach (['jws_compact', 'jws_json_flattened', 'jws_json_general'] as $serialization) {
            for ($seed = 1; $seed <= $cases; ++$seed) {
                yield sprintf('%s, seed %d', $serialization, $seed) => [$serialization, $seed];
            }
        }
    }

    /**
     * @param array<int, JWK> $keys
     */
    private function assertEverySignatureVerifies(JWS $jws, array $keys, ?string $detachedPayload): void
    {
        $verifier = $this->getJWSVerifierFactory()
            ->create(self::ALGORITHMS);
        foreach ($keys as $index => $key) {
            static::assertTrue($verifier->verifyWithKey($jws, $key, $index, $detachedPayload));
        }
    }

    private function assertSameSignature(Signature $expected, Signature $actual): void
    {
        static::assertSame($expected->getSignature(), $actual->getSignature());
        static::assertSame($expected->getProtectedHeader(), $actual->getProtectedHeader());
        static::assertSame($expected->getEncodedProtectedHeader(), $actual->getEncodedProtectedHeader());
        static::assertSame($expected->getHeader(), $actual->getHeader());
    }

    private function randomKey(Randomizer $randomizer): JWK
    {
        return new JWK([
            'kty' => 'oct',
            'k' => Base64UrlSafe::encodeUnpadded($randomizer->getBytes(64)),
        ]);
    }

    /**
     * @return array<string, mixed>
     */
    private function randomProtectedHeader(Randomizer $randomizer): array
    {
        $header = [
            'alg' => self::ALGORITHMS[$randomizer->getInt(0, 2)],
        ];
        if ($randomizer->getInt(0, 1) === 1) {
            $header['kid'] = Base64UrlSafe::encodeUnpadded($randomizer->getBytes($randomizer->getInt(1, 16)));
        }
        if ($randomizer->getInt(0, 1) === 1) {
            $header['iat'] = $randomizer->getInt(0, 2_000_000_000);
        }

        return $header;
    }

    /**
     * @return array<string, mixed>
     */
    private function randomHeader(Randomizer $randomizer): array
    {
        $header = [];
        $count = $randomizer->getInt(0, 3);
        for ($i = 0; $i < $count; ++$i) {
            $header[sprintf('x%d', $i)] = Base64UrlSafe::encodeUnpadded(
                $randomizer->getBytes($randomizer->getInt(1, 16))
            );
        }

        return $header;
    }
}
