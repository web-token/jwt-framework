<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Core;

use InvalidArgumentException;
use Jose\Component\Core\JWK;
use Jose\Component\Core\JWKSet;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function count;
use function hrtime;
use function min;
use const JSON_THROW_ON_ERROR;
use const PHP_INT_MAX;

/**
 * @internal
 */
final class JWKSetTest extends TestCase
{
    #[Test]
    public function iCanSelectAKeyInAKeySet(): void
    {
        $jwkset = $this->getPublicKeySet();

        $jwk = $jwkset->selectKey('enc');
        static::assertInstanceOf(JWK::class, $jwk);
    }

    #[Test]
    public function iCannotSelectAKeyFromAKeySetWithUnsupportedUsageParameter(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('Allowed key types are "sig" or "enc".');

        $jwkset = $this->getPublicKeySet();
        $jwkset->selectKey('foo');
    }

    #[Test]
    public function iCannotCreateAKeySetWithBadArguments(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('Invalid data.');

        JWKSet::createFromKeyData([
            'keys' => true,
        ]);
    }

    #[Test]
    public function iCanGetAllKeysInAKeySet(): void
    {
        $jwkset = $this->getPublicKeySet();
        static::assertCount(3, $jwkset->all());
    }

    #[Test]
    public function iCanAddKeysInAKeySet(): void
    {
        $jwkset = $this->getPublicKeySet();
        $new_jwkset = $jwkset->with(new JWK([
            'kty' => 'none',
        ]));
        static::assertCount(4, $new_jwkset->all());
        static::assertNotSame($jwkset, $new_jwkset);
    }

    #[Test]
    public function iCanSelectAKeyWithAlgorithm(): void
    {
        $jwkset = $this->getPublicKeySet();

        $jwk = $jwkset->selectKey('enc', new FooAlgorithm());
        static::assertInstanceOf(JWK::class, $jwk);
        static::assertSame([
            'kid' => '71ee230371d19630bc17fb90ccf20ae632ad8cf8',
            'kty' => 'FOO',
            'alg' => 'foo',
            'use' => 'enc',
        ], $jwk->all());
    }

    #[Test]
    public function iCanSelectAKeyWithAlgorithmAndKeyId(): void
    {
        $jwkset = $this->getPublicKeySet();

        $jwk = $jwkset->selectKey('sig', new FooAlgorithm(), [
            'kid' => '02491f945c951adf156f370788e8ccdabf8877a8',
        ]);
        static::assertInstanceOf(JWK::class, $jwk);
        static::assertSame([
            'kid' => '02491f945c951adf156f370788e8ccdabf8877a8',
            'kty' => 'FOO',
            'alg' => 'foo',
            'use' => 'sig',
        ], $jwk->all());
    }

    #[Test]
    public function iCanSelectAKeyWithWithKeyId(): void
    {
        $jwkset = $this->getPublicKeySet();

        $jwk = $jwkset->selectKey('sig', null, [
            'kid' => '02491f945c951adf156f370788e8ccdabf8877a8',
        ]);
        static::assertInstanceOf(JWK::class, $jwk);
        static::assertSame([
            'kid' => '02491f945c951adf156f370788e8ccdabf8877a8',
            'kty' => 'FOO',
            'alg' => 'foo',
            'use' => 'sig',
        ], $jwk->all());
    }

    #[Test]
    public function theKeySetDoesNotContainsSuitableAKeyThatFitsOnTheRequirements(): void
    {
        $jwkset = $this->getPublicKeySet();

        $jwk = $jwkset->selectKey('enc', null, [
            'kid' => '02491f945c951adf156f370788e8ccdabf8877a8',
        ]);
        static::assertNull($jwk);
    }

    #[Test]
    public function iCanCreateAKeySetUsingValues(): void
    {
        $values = [
            'keys' => [[
                'kid' => '71ee230371d19630bc17fb90ccf20ae632ad8cf8',
                'kty' => 'FOO',
                'alg' => 'foo',
                'use' => 'sig',
            ]],
        ];
        $jwkset = JWKSet::createFromKeyData($values);
        static::assertCount(1, $jwkset);
        static::assertTrue($jwkset->has('71ee230371d19630bc17fb90ccf20ae632ad8cf8'));
        static::assertFalse($jwkset->has(0));
    }

    #[Test]
    public function keySet(): void
    {
        $jwk1 = new JWK([
            'kty' => 'EC',
            'crv' => 'P-256',
            'x' => 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
            'y' => 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
            'use' => 'sign',
            'key_ops' => ['sign'],
            'alg' => 'ES256',
            'kid' => '0123456789',
        ]);

        $jwk2 = new JWK([
            'kty' => 'EC',
            'crv' => 'P-256',
            'x' => 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
            'y' => 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
            'd' => 'jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI',
            'use' => 'sign',
            'key_ops' => ['verify'],
            'alg' => 'ES256',
            'kid' => '9876543210',
        ]);

        $jwkset = new JWKSet([$jwk1]);
        $jwkset = $jwkset->with($jwk2);

        static::assertSame(
            '{"keys":[{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","use":"sign","key_ops":["sign"],"alg":"ES256","kid":"0123456789"},{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","d":"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI","use":"sign","key_ops":["verify"],"alg":"ES256","kid":"9876543210"}]}',
            json_encode($jwkset, JSON_THROW_ON_ERROR)
        );
        static::assertCount(2, $jwkset);
        static::assertCount(2, $jwkset);
        static::assertTrue($jwkset->has('0123456789'));
        static::assertTrue($jwkset->has('9876543210'));
        static::assertFalse($jwkset->has(0));

        foreach ($jwkset as $key) {
            static::assertSame('EC', $key->get('kty'));
        }

        static::assertSame('9876543210', $jwkset->get('9876543210')->get('kid'));
        $jwkset = $jwkset->without('9876543210');
        $jwkset = $jwkset->without('9876543210');

        static::assertCount(1, $jwkset);
        static::assertCount(1, $jwkset);

        $jwkset = $jwkset->without('0123456789');
        static::assertCount(0, $jwkset);
    }

    #[Test]
    public function keysSharingTheSameKidAreAllKept(): void
    {
        $jwkset = new JWKSet([
            new JWK([
                'kty' => 'oct',
                'kid' => 'k1',
                'k' => 'AAAA',
            ]),
            new JWK([
                'kty' => 'oct',
                'kid' => 'k1',
                'k' => 'BBBB',
            ]),
            new JWK([
                'kty' => 'oct',
                'kid' => 'k2',
                'k' => 'CCCC',
            ]),
        ]);

        static::assertCount(3, $jwkset);
        static::assertSame(
            '{"keys":[{"kty":"oct","kid":"k1","k":"AAAA"},{"kty":"oct","kid":"k1","k":"BBBB"},{"kty":"oct","kid":"k2","k":"CCCC"}]}',
            json_encode($jwkset, JSON_THROW_ON_ERROR)
        );
        static::assertTrue($jwkset->has('k1'));
        static::assertSame('AAAA', $jwkset->get('k1')->get('k'));
    }

    #[Test]
    public function keysSharingTheSameKidAreAllKeptWhenCreatedFromKeyData(): void
    {
        $jwkset = JWKSet::createFromKeyData([
            'keys' => [
                [
                    'kty' => 'oct',
                    'kid' => 'k1',
                    'k' => 'AAAA',
                ],
                [
                    'kty' => 'oct',
                    'kid' => 'k1',
                    'k' => 'BBBB',
                ],
            ],
        ]);

        static::assertCount(2, $jwkset);
        static::assertSame('AAAA', $jwkset->get('k1')->get('k'));
    }

    #[Test]
    public function keysSharingTheSameKidAreAllKeptWhenAddedOneByOne(): void
    {
        $jwkset = new JWKSet([]);
        $jwkset = $jwkset->with(new JWK([
            'kty' => 'oct',
            'kid' => 'k1',
            'k' => 'AAAA',
        ]));
        $jwkset = $jwkset->with(new JWK([
            'kty' => 'oct',
            'kid' => 'k1',
            'k' => 'BBBB',
        ]));

        static::assertCount(2, $jwkset);
        static::assertSame('AAAA', $jwkset->get('k1')->get('k'));
    }

    #[Test]
    public function keysSharingTheSameKidAreRemovedOneByOne(): void
    {
        $jwkset = new JWKSet([
            new JWK([
                'kty' => 'oct',
                'kid' => 'k1',
                'k' => 'AAAA',
            ]),
            new JWK([
                'kty' => 'oct',
                'kid' => 'k1',
                'k' => 'BBBB',
            ]),
        ]);

        $jwkset = $jwkset->without('k1');
        static::assertCount(1, $jwkset);
        static::assertTrue($jwkset->has('k1'));
        static::assertSame('BBBB', $jwkset->get('k1')->get('k'));

        $jwkset = $jwkset->without('k1');
        static::assertCount(0, $jwkset);
        static::assertFalse($jwkset->has('k1'));
    }

    /**
     * The key set is readonly: with() and without() return a new key set in which the other keys keep their index.
     */
    #[Test]
    public function addingAndRemovingAKeyKeepsTheIndexOfTheOtherKeys(): void
    {
        $first = new JWK([
            'kty' => 'oct',
            'k' => 'AAAA',
        ]);
        $second = new JWK([
            'kty' => 'oct',
            'k' => 'BBBB',
        ]);
        $identified = new JWK([
            'kty' => 'oct',
            'kid' => 5,
            'k' => 'CCCC',
        ]);
        $added = new JWK([
            'kty' => 'oct',
            'k' => 'DDDD',
        ]);
        $jwkset = new JWKSet([$first, $second, $identified]);

        $without = $jwkset->without(0);
        $with = $without->with($added);

        static::assertSame([
            0 => $first,
            1 => $second,
            5 => $identified,
        ], $jwkset->all());
        static::assertSame([
            1 => $second,
            5 => $identified,
        ], $without->all());
        static::assertSame([
            1 => $second,
            5 => $identified,
            6 => $added,
        ], $with->all());
        static::assertSame($second, $with->get(1));
        static::assertFalse($with->has(0));
    }

    #[Test]
    public function aKeySharingTheKidOfAnUnusableKeyCanStillBeSelected(): void
    {
        $jwkset = new JWKSet([
            new JWK([
                'kty' => 'BAR',
                'kid' => 'k1',
                'use' => 'sig',
            ]),
            new JWK([
                'kty' => 'FOO',
                'kid' => 'k1',
                'alg' => 'foo',
                'use' => 'sig',
            ]),
        ]);

        $jwk = $jwkset->selectKey('sig', new FooAlgorithm(), [
            'kid' => 'k1',
        ]);

        static::assertInstanceOf(JWK::class, $jwk);
        static::assertSame('FOO', $jwk->get('kty'));
    }

    #[Test]
    public function keySet2(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('Undefined index.');

        $jwk1 = new JWK([
            'kty' => 'EC',
            'crv' => 'P-256',
            'x' => 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
            'y' => 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
            'use' => 'sign',
            'key_ops' => ['sign'],
            'alg' => 'ES256',
            'kid' => '0123456789',
        ]);

        $jwk2 = new JWK([
            'kty' => 'EC',
            'crv' => 'P-256',
            'x' => 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
            'y' => 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
            'd' => 'jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI',
            'use' => 'sign',
            'key_ops' => ['verify'],
            'alg' => 'ES256',
            'kid' => '9876543210',
        ]);

        $jwkset = new JWKSet([$jwk1, $jwk2]);

        $jwkset->get(2);
    }

    private function getPublicKeySet(): JWKSet
    {
        $keys = [
            'keys' => [
                [
                    'kid' => '71ee230371d19630bc17fb90ccf20ae632ad8cf8',
                    'kty' => 'FOO',
                    'alg' => 'foo',
                    'use' => 'enc',
                ],
                [
                    'kid' => '02491f945c951adf156f370788e8ccdabf8877a8',
                    'kty' => 'FOO',
                    'alg' => 'foo',
                    'use' => 'sig',
                ],
                [
                    'kty' => 'EC',
                    'crv' => 'P-256',
                    'x' => 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
                    'y' => 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
                ],
            ],
        ];

        return JWKSet::createFromKeyData($keys);
    }

    /**
     * Whoever serves a key set chooses the number of keys. Eight times as many keys must take about eight times as long
     * to store, not about sixty-four times as long as when every key was stored in a copy of the keys stored before.
     */
    #[Test]
    public function theConstructionTimeGrowsLinearlyWithTheNumberOfKeys(): void
    {
        $fewKeys = self::keys(500);
        $manyKeys = self::keys(4_000);

        $fewKeysTime = PHP_INT_MAX;
        $manyKeysTime = PHP_INT_MAX;
        for ($i = 0; $i < 5; ++$i) {
            $fewKeysTime = min($fewKeysTime, self::timeToBuild($fewKeys));
            $manyKeysTime = min($manyKeysTime, self::timeToBuild($manyKeys));
        }

        static::assertLessThan(16 * $fewKeysTime, $manyKeysTime);
    }

    /**
     * The same bound when the key set is created from the decoded document, as JKUFactory and the key set sources do.
     */
    #[Test]
    public function theCreationTimeFromKeyDataGrowsLinearlyWithTheNumberOfKeys(): void
    {
        $fewKeys = self::keyData(500);
        $manyKeys = self::keyData(4_000);

        $fewKeysTime = PHP_INT_MAX;
        $manyKeysTime = PHP_INT_MAX;
        for ($i = 0; $i < 5; ++$i) {
            $fewKeysTime = min($fewKeysTime, self::timeToCreateFromKeyData($fewKeys, 500));
            $manyKeysTime = min($manyKeysTime, self::timeToCreateFromKeyData($manyKeys, 4_000));
        }

        static::assertLessThan(16 * $fewKeysTime, $manyKeysTime);
    }

    /**
     * @return list<JWK>
     */
    private static function keys(int $count): array
    {
        $keys = [];
        for ($i = 0; $i < $count; ++$i) {
            $keys[] = new JWK([
                'kty' => 'oct',
                'k' => 'AAAA',
                'kid' => 'key-' . $i,
            ]);
        }

        return $keys;
    }

    /**
     * @return array{keys: list<array<string, string>>}
     */
    private static function keyData(int $count): array
    {
        $keys = [];
        for ($i = 0; $i < $count; ++$i) {
            $keys[] = [
                'kty' => 'oct',
                'k' => 'AAAA',
                'kid' => 'key-' . $i,
            ];
        }

        return [
            'keys' => $keys,
        ];
    }

    /**
     * @param list<JWK> $keys
     */
    private static function timeToBuild(array $keys): int
    {
        $start = hrtime(true);
        $jwkset = new JWKSet($keys);
        $time = hrtime(true) - $start;

        static::assertCount(count($keys), $jwkset);

        return $time;
    }

    /**
     * @param array{keys: list<array<string, string>>} $data
     */
    private static function timeToCreateFromKeyData(array $data, int $count): int
    {
        $start = hrtime(true);
        $jwkset = JWKSet::createFromKeyData($data);
        $time = hrtime(true) - $start;

        static::assertCount($count, $jwkset);

        return $time;
    }
}
