<?php

declare(strict_types=1);

namespace Jose\Tests\Component\NestedToken;

use Jose\Component\Checker\HeaderCheckerManagerFactory;
use Jose\Component\Core\AlgorithmManagerFactory;
use Jose\Component\Core\JWK;
use Jose\Component\Core\JWKSet;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\NestedToken\NestedTokenBuilderFactory;
use Jose\Component\NestedToken\NestedTokenLoader;
use Jose\Component\NestedToken\NestedTokenLoaderFactory;
use Jose\Component\Signature\Algorithm\HS256;
use Jose\Component\Signature\JWSBuilderFactory;
use Jose\Component\Signature\JWSLoaderFactory;
use Jose\Component\Signature\JWSTokenSupport;
use Jose\Component\Signature\JWSVerifierFactory;
use Jose\Component\Signature\Serializer\CompactSerializer;
use Jose\Component\Signature\Serializer\JWSSerializerManagerFactory;
use PHPUnit\Framework\Attributes\Test;

/**
 * The nested token loader returns a result object that carries the index of the verified signature.
 *
 * @internal
 */
final class ResultObjectsTest extends NestedTokenTestCase
{
    private ?JWK $encryptionKey = null;

    private ?JWK $signatureKey = null;

    #[Test]
    public function theLoaderReturnsTheIndexOfTheVerifiedSignature(): void
    {
        $result = $this->getNestedTokenLoader()
            ->loadAndVerify(
                $this->createToken(),
                new JWKSet([$this->getEncryptionKey()]),
                new JWKSet([$this->getSignatureKey()])
            );

        static::assertSame('Live long and prosper.', $result->getJws()->getPayload());
        static::assertSame(0, $result->getSignatureIndex());
        static::assertSame($this->getSignatureKey()->all(), $result->getKey()->all());
    }

    private function getNestedTokenLoader(): NestedTokenLoader
    {
        $headerCheckerManagerFactory = new HeaderCheckerManagerFactory();
        $headerCheckerManagerFactory->addTokenTypeSupport(new JWSTokenSupport());
        $loaderFactory = new NestedTokenLoaderFactory(
            $this->getJWELoaderFactory(),
            new JWSLoaderFactory(
                $this->getJWSSerializerManagerFactory(),
                new JWSVerifierFactory($this->getSignatureAlgorithmManagerFactory()),
                $headerCheckerManagerFactory
            )
        );

        return $loaderFactory->create(['jwe_compact'], ['A256KW', 'A256GCM'], [], ['jws_compact'], ['HS256'], []);
    }

    private function getSignatureAlgorithmManagerFactory(): AlgorithmManagerFactory
    {
        return new AlgorithmManagerFactory([new HS256()]);
    }

    private function getJWSSerializerManagerFactory(): JWSSerializerManagerFactory
    {
        $factory = new JWSSerializerManagerFactory();
        $factory->add(new CompactSerializer());

        return $factory;
    }

    private function getEncryptionKey(): JWK
    {
        $this->encryptionKey ??= (new JWKFactory())->oct(256, [
            'alg' => 'A256KW',
            'use' => 'enc',
        ]);

        return $this->encryptionKey;
    }

    private function getSignatureKey(): JWK
    {
        $this->signatureKey ??= (new JWKFactory())->oct(512, [
            'alg' => 'HS256',
            'use' => 'sig',
        ]);

        return $this->signatureKey;
    }

    private function createToken(): string
    {
        $builderFactory = new NestedTokenBuilderFactory(
            $this->getJWEBuilderFactory(),
            $this->getJWESerializerManagerFactory(),
            new JWSBuilderFactory($this->getSignatureAlgorithmManagerFactory()),
            $this->getJWSSerializerManagerFactory()
        );
        $builder = $builderFactory->create(['jwe_compact'], ['A256KW', 'A256GCM'], ['jws_compact'], ['HS256']);

        return $builder->create(
            'Live long and prosper.',
            [
                [
                    'key' => $this->getSignatureKey(),
                    'protected_header' => [
                        'alg' => 'HS256',
                    ],
                ],
            ],
            'jws_compact',
            [
                'alg' => 'A256KW',
                'enc' => 'A256GCM',
            ],
            [],
            [
                [
                    'key' => $this->getEncryptionKey(),
                ],
            ],
            'jwe_compact'
        );
    }
}
