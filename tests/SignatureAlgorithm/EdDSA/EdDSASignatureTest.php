<?php

declare(strict_types=1);

namespace Jose\Tests\SignatureAlgorithm\EdDSA;

use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\Exception\LogicException;
use Jose\Component\Core\JWK;
use Jose\Component\Core\Util\Base64UrlSafe;
use Jose\Component\Signature\Algorithm\EdDSA;
use Jose\Component\Signature\JWSVerifier;
use Jose\Component\Signature\Serializer\CompactSerializer;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Throwable;

/**
 * @internal
 */
final class EdDSASignatureTest extends TestCase
{
    /**
     * @see https://tools.ietf.org/html/rfc8037#appendix-A.5
     */
    #[Test]
    public function edDSAVerifyAlgorithm(): void
    {
        $key = new JWK([
            'kty' => 'OKP',
            'crv' => 'Ed25519',
            'd' => 'nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A',
            'x' => '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
        ]);

        $eddsa = new EdDSA();
        $input = 'eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc';
        $signature = Base64UrlSafe::decode(
            'hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg'
        );

        static::assertTrue($eddsa->verify($key, $input, $signature));
    }

    /**
     * The identifier is deprecated by RFC 9864: no new token is signed with it.
     */
    #[Test]
    public function signingWithEdDSAIsRefused(): void
    {
        $key = new JWK([
            'kty' => 'OKP',
            'crv' => 'Ed25519',
            'd' => 'nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A',
            'x' => '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
        ]);

        try {
            (new EdDSA())->sign($key, 'eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc');
        } catch (Throwable $exception) {
            static::assertSame(LogicException::class, $exception::class);
            static::assertSame(
                'Signing with the "EdDSA" algorithm is not possible. Use the fully-specified "Ed25519" algorithm instead: the key is unchanged, only the "alg" value differs.',
                $exception->getMessage()
            );

            return;
        }

        static::fail('A token has been signed with "EdDSA".');
    }

    /**
     * The tokens signed with the identifier before it was deprecated are still verified.
     *
     * @see https://tools.ietf.org/html/rfc8037#appendix-A.5
     */
    #[Test]
    public function aTokenSignedWithEdDSAIsStillVerified(): void
    {
        $key = new JWK([
            'kty' => 'OKP',
            'crv' => 'Ed25519',
            'x' => '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
        ]);
        $jws = (new CompactSerializer())->unserialize(
            'eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg'
        );

        $result = (new JWSVerifier(new AlgorithmManager([new EdDSA()])))->verify($jws, $key, 0);

        static::assertTrue($result->isVerified());
    }
}
