<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Encryption;

use Jose\Component\Core\JWK;
use Jose\Component\Core\Util\Base64UrlSafe;
use Jose\Component\Encryption\JWE;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Random\Engine\Mt19937;
use Random\Randomizer;
use function array_keys;
use function chr;
use function getenv;
use function ord;
use function sprintf;
use function strlen;

/**
 * Round-trip properties of the JWE returned by the decrypter, over seeded random tokens. The decrypted JWE is a new
 * token built with every part of the one it was given plus the payload: the ciphertext, the IV, the tag, the
 * additional authenticated data, the headers and the recipients are those that were read, whatever the recipient
 * that was decrypted. A failing case names its seed in the data set, so that it can be replayed.
 *
 * The number of cases per serialization defaults to 40 and can be raised with the PROPERTY_CASES environment variable.
 *
 * @internal
 */
final class JWEDecryptionPropertyTest extends EncryptionTestCase
{
    private const array KEY_ENCRYPTION_ALGORITHMS = [
        'A128KW' => 16,
        'A192KW' => 24,
        'A256KW' => 32,
    ];

    private const array CONTENT_ENCRYPTION_ALGORITHMS = ['A128GCM', 'A256GCM', 'A128CBC-HS256', 'A256CBC-HS512'];

    #[Test]
    #[DataProvider('seeds')]
    public function theDecryptedJweKeepsEveryPartOfTheTokenItWasGiven(string $serialization, int $seed): void
    {
        $randomizer = new Randomizer(new Mt19937($seed));
        [$jwe, $keys, $payload] = $this->buildRandomJWE($serialization, $randomizer);

        $token = $this->getJWESerializerManager()
            ->serialize($serialization, $jwe, $serialization === 'jwe_json_general' ? null : 0);
        $loaded = $this->getJWESerializerManager()
            ->unserialize($token);
        static::assertNull($loaded->getPayload());

        $decrypter = $this->getJWEDecrypterFactory()
            ->create([...array_keys(self::KEY_ENCRYPTION_ALGORITHMS), ...self::CONTENT_ENCRYPTION_ALGORITHMS]);
        foreach ($keys as $index => $key) {
            $result = $decrypter->decrypt($loaded, $key, $index);

            static::assertTrue($result->isDecrypted());
            static::assertSame($index, $result->getRecipientIndex());
            $decrypted = $result->getJwe();
            static::assertNotSame($loaded, $decrypted);
            static::assertSame($payload, $decrypted->getPayload());
            static::assertNull($loaded->getPayload());
            $this->assertSameParts($loaded, $decrypted);
            static::assertSame(
                $token,
                $this->getJWESerializerManager()
                    ->serialize($serialization, $decrypted, $serialization === 'jwe_json_general' ? null : 0)
            );
        }
    }

    #[Test]
    #[DataProvider('seeds')]
    public function aJweWithAnAlteredTagIsNotDecrypted(string $serialization, int $seed): void
    {
        $randomizer = new Randomizer(new Mt19937($seed));
        [$jwe, $keys] = $this->buildRandomJWE($serialization, $randomizer);
        $tag = $jwe->getTag();
        $position = $randomizer->getInt(0, strlen($tag) - 1);
        $tag[$position] = chr(ord($tag[$position]) ^ (1 << $randomizer->getInt(0, 7)));
        $altered = new JWE(
            $jwe->getCiphertext(),
            $jwe->getIV(),
            $tag,
            $jwe->getAAD(),
            $jwe->getSharedHeader(),
            $jwe->getSharedProtectedHeader(),
            $jwe->getEncodedSharedProtectedHeader(),
            $jwe->getRecipients()
        );

        $result = $this->getJWEDecrypterFactory()
            ->create([...array_keys(self::KEY_ENCRYPTION_ALGORITHMS), ...self::CONTENT_ENCRYPTION_ALGORITHMS])
            ->decrypt($altered, $keys[0], 0);

        static::assertFalse($result->isDecrypted());
    }

    /**
     * @return iterable<string, array{string, int}>
     */
    public static function seeds(): iterable
    {
        $cases = (int) (getenv('PROPERTY_CASES') ?: 40);
        foreach (['jwe_compact', 'jwe_json_flattened', 'jwe_json_general'] as $serialization) {
            for ($seed = 1; $seed <= $cases; ++$seed) {
                yield sprintf('%s, seed %d', $serialization, $seed) => [$serialization, $seed];
            }
        }
    }

    /**
     * @return array{JWE, list<JWK>, string}
     */
    private function buildRandomJWE(string $serialization, Randomizer $randomizer): array
    {
        $compact = $serialization === 'jwe_compact';
        $count = $serialization === 'jwe_json_general' ? $randomizer->getInt(1, 3) : 1;
        $payload = $randomizer->getBytes($randomizer->getInt(1, 128));
        $sharedProtectedHeader = [
            'enc' => self::CONTENT_ENCRYPTION_ALGORITHMS[$randomizer->getInt(0, 3)],
        ];
        if ($randomizer->getInt(0, 1) === 1) {
            $sharedProtectedHeader['kid'] = Base64UrlSafe::encodeUnpadded($randomizer->getBytes(8));
        }
        $algorithms = array_keys(self::KEY_ENCRYPTION_ALGORITHMS);
        if ($compact) {
            $sharedProtectedHeader['alg'] = $algorithms[$randomizer->getInt(0, 2)];
        }

        $builder = $this->getJWEBuilderFactory()
            ->create([...$algorithms, ...self::CONTENT_ENCRYPTION_ALGORITHMS])
            ->withPayload($payload)
            ->withSharedProtectedHeader($sharedProtectedHeader);
        if (! $compact) {
            $builder = $builder->withSharedHeader([
                'x' => Base64UrlSafe::encodeUnpadded($randomizer->getBytes($randomizer->getInt(1, 16))),
            ]);
            if ($randomizer->getInt(0, 1) === 1) {
                $builder = $builder->withAAD($randomizer->getBytes($randomizer->getInt(1, 32)));
            }
        }

        $keys = [];
        for ($i = 0; $i < $count; ++$i) {
            $algorithm = $compact ? $sharedProtectedHeader['alg'] : $algorithms[$randomizer->getInt(0, 2)];
            $keys[] = new JWK([
                'kty' => 'oct',
                'k' => Base64UrlSafe::encodeUnpadded(
                    $randomizer->getBytes(self::KEY_ENCRYPTION_ALGORITHMS[$algorithm])
                ),
            ]);
            $builder = $builder->addRecipient($keys[$i], $compact ? [] : [
                'alg' => $algorithm,
            ]);
        }

        return [$builder->build(), $keys, $payload];
    }

    private function assertSameParts(JWE $expected, JWE $actual): void
    {
        static::assertSame($expected->getCiphertext(), $actual->getCiphertext());
        static::assertSame($expected->getIV(), $actual->getIV());
        static::assertSame($expected->getTag(), $actual->getTag());
        static::assertSame($expected->getAAD(), $actual->getAAD());
        static::assertSame($expected->getSharedHeader(), $actual->getSharedHeader());
        static::assertSame($expected->getSharedProtectedHeader(), $actual->getSharedProtectedHeader());
        static::assertSame($expected->getEncodedSharedProtectedHeader(), $actual->getEncodedSharedProtectedHeader());
        static::assertSame($expected->getRecipients(), $actual->getRecipients());
    }
}
