<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Encryption;

use InvalidArgumentException;
use Jose\Component\Core\JWK;
use Jose\Component\Core\JWKSet;
use Jose\Component\Core\Util\Base64UrlSafe;
use Jose\Component\Encryption\Algorithm\KeyEncryption\ECDHSS;
use Jose\Component\Encryption\JWE;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;

/**
 * A static key agreement only uses the two static keys, whichever of them is given as the private one. The private one
 * is a key of the curve of the public one: the "d" parameter of another key is never read as a scalar of that curve.
 *
 * @internal
 */
final class ECDHSSStaticKeysTest extends EncryptionTestCase
{
    private const PAYLOAD = 'Live long and prosper.';

    private const KEYS = [
        'P-256' => [
            'sender' => [
                'kty' => 'EC',
                'crv' => 'P-256',
                'x' => 'OSo9FXcQCqDR6G3INwuMZn9_StSV6eLKn1KQIWufuyA',
                'y' => 'c4v6g44omMI_949wkYtJSG_pOyhyqqqJ7zqqdv5vwGU',
                'd' => 'xBRebaWQIa9DAxChfcOGDnfM39RMILisUxW16XHVN7c',
            ],
            'recipient' => [
                'kty' => 'EC',
                'crv' => 'P-256',
                'x' => 'weNJy2HscCSM6AEDTDg04biOvhFhyyWvOHQfeF_PxMQ',
                'y' => 'e8lnCO-AlStT-NJVX-crhB7QRYhiix03illJOVAOyck',
                'd' => 'VEmDZpDXXK8p8N0Cndsxs924q6nS1RXFASRl6BfUqdw',
            ],
            'third party' => [
                'kty' => 'EC',
                'crv' => 'P-256',
                'x' => 'gI0GAILBdu7T53akrFmMyGcsF3n5dO7MmwNBHKW5SV0',
                'y' => 'SLW_xSffzlPWrHEVI30DHM_4egVwt3NQqeUD7nMFpps',
                'd' => '0_NxaRPUMQoAJt50Gz8YiTr8gRTwyEaCumd-MToTmIo',
            ],
        ],
        'X25519' => [
            'sender' => [
                'kty' => 'OKP',
                'crv' => 'X25519',
                'x' => 'hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo',
                'd' => 'dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo',
            ],
            'recipient' => [
                'kty' => 'OKP',
                'crv' => 'X25519',
                'x' => '3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08',
                'd' => 'XasIfmJKikt54X-Lg4AO5m87sSkmGLb9HC-LJ_-I4Os',
            ],
            'third party' => [
                'kty' => 'OKP',
                'crv' => 'X25519',
                'x' => 'EgTWq4kcecpV4e71xnEdMFIYF67Vtvq1CfevmAWtxSA',
                'd' => '-92XwNh9WRzVei8u5bA1LaUKVXOWnJIwFwxfrQz_rNk',
            ],
        ],
        'Ed25519' => [
            'sender' => [
                'kty' => 'OKP',
                'crv' => 'Ed25519',
                'x' => 'KyFV9qpJOgNldRUY0lOjNyCwCLTBr5doD_CrGswfjyc',
                'd' => 'vJIqyZnAAyfSkVcCoHTLcXmgLzDKWfKY9igRhscjAfI',
            ],
        ],
    ];

    private const ALGORITHMS = ['ECDH-SS', 'ECDH-SS+A128KW', 'ECDH-SS+A192KW', 'ECDH-SS+A256KW'];

    #[Test]
    #[DataProvider('curves')]
    public function theAgreementKeyDoesNotDependOnTheEphemeralKeyOfTheHeader(string $crv): void
    {
        $ecdhss = new ECDHSS();
        $header = [
            'epk' => self::key($crv, 'third party')->toPublic()->all(),
        ];

        static::assertSame(
            $ecdhss->getAgreementKey(128, 'A128GCM', self::key($crv, 'recipient')->toPublic(), self::key($crv, 'sender'))
                ->getKey(),
            $ecdhss->getAgreementKey(
                128,
                'A128GCM',
                self::key($crv, 'recipient'),
                self::key($crv, 'sender')->toPublic(),
                $header
            )->getKey()
        );
    }

    #[Test]
    #[DataProvider('algorithmsAndCurves')]
    public function theTokenIsDecryptedWithThePrivateKeyOfTheRecipientAndThePublicKeyOfTheSender(
        string $alg,
        string $crv
    ): void {
        $jwe = $this->encrypt($alg, self::key($crv, 'sender'), self::key($crv, 'recipient'));

        static::assertSame(
            self::PAYLOAD,
            $this->decrypt($alg, $jwe, [self::key($crv, 'recipient')], self::key($crv, 'sender')->toPublic())
        );
    }

    #[Test]
    #[DataProvider('algorithmsAndCurves')]
    public function theTokenIsStillDecryptedWithThePublicKeyOfTheSenderAndThePrivateKeyOfTheRecipient(
        string $alg,
        string $crv
    ): void {
        $jwe = $this->encrypt($alg, self::key($crv, 'sender'), self::key($crv, 'recipient'));

        static::assertSame(
            self::PAYLOAD,
            $this->decrypt($alg, $jwe, [self::key($crv, 'sender')->toPublic()], self::key($crv, 'recipient'))
        );
    }

    #[Test]
    #[DataProvider('algorithmsAndCurves')]
    public function aTokenCarryingAnEphemeralKeyIsNotDecryptedWithThePrivateKeyOfTheRecipientAlone(
        string $alg,
        string $crv
    ): void {
        $thirdParty = self::key($crv, 'third party');
        $jwe = $this->encrypt($alg, $thirdParty, self::key($crv, 'recipient'), [
            'epk' => $thirdParty->toPublic()
                ->all(),
        ]);
        $keys = [self::key($crv, 'recipient'), self::key($crv, 'sender')->toPublic()];

        static::assertNull($this->decrypt($alg, $jwe, $keys, self::key($crv, 'recipient')));
        static::assertNull($this->decrypt($alg, $jwe, $keys, self::key($crv, 'sender')->toPublic()));
    }

    /**
     * The token is made for the third party. Each foreign key starts its "d" parameter with the private key of the
     * third party: if that parameter were read as a scalar of P-256, the foreign key would decrypt the token.
     */
    #[Test]
    #[DataProvider('algorithmsAndForeignKeys')]
    public function aKeyOfAnotherTypeOrCurveInTheKeySetIsNotThePrivateKeyOfTheAgreement(string $alg, string $kind): void
    {
        $thirdParty = self::key('P-256', 'third party');
        $sender = self::key('P-256', 'sender');
        $jwe = $this->encrypt($alg, $sender, $thirdParty);

        static::assertSame(self::PAYLOAD, $this->decrypt($alg, $jwe, [$thirdParty], $sender->toPublic()));
        static::assertNull($this->decrypt($alg, $jwe, [self::foreignKey($kind, $thirdParty)], $sender->toPublic()));
    }

    #[Test]
    #[DataProvider('algorithmsAndForeignKeys')]
    public function aKeyOfAnotherTypeOrCurveIsNotThePrivateKeyOfTheRecipient(string $alg, string $kind): void
    {
        $thirdParty = self::key('P-256', 'third party');
        $sender = self::key('P-256', 'sender');
        $jwe = $this->encrypt($alg, $sender, $thirdParty);

        static::assertSame(self::PAYLOAD, $this->decrypt($alg, $jwe, [$sender->toPublic()], $thirdParty));
        static::assertNull($this->decrypt($alg, $jwe, [$sender->toPublic()], self::foreignKey($kind, $thirdParty)));
    }

    #[Test]
    #[DataProvider('keyAgreementAlgorithms')]
    public function aKeyOfAnotherTypeIsRefusedAsTheSenderKey(string $alg): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('Wrong key type.');

        $this->encrypt($alg, self::foreignKey('RSA', self::key('P-256', 'sender')), self::key('P-256', 'recipient'));
    }

    #[Test]
    #[DataProvider('algorithmsAndCurvesOfTheTwoKeys')]
    public function aKeyOfAnotherCurveIsRefusedAsTheSenderKey(string $alg, string $senderCrv, string $recipientCrv): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Unable to derive the key');

        $this->encrypt($alg, self::key($senderCrv, 'sender'), self::key($recipientCrv, 'recipient'));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function curves(): iterable
    {
        yield 'P-256' => ['P-256'];
        yield 'X25519' => ['X25519'];
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function algorithmsAndForeignKeys(): iterable
    {
        foreach (self::ALGORITHMS as $alg) {
            foreach (['RSA', 'X25519', 'Ed25519', 'P-384'] as $kind) {
                yield $alg . ', ' . $kind => [$alg, $kind];
            }
        }
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function keyAgreementAlgorithms(): iterable
    {
        foreach (['ECDH-ES', 'ECDH-ES+A128KW', ...self::ALGORITHMS] as $alg) {
            yield $alg => [$alg];
        }
    }

    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function algorithmsAndCurvesOfTheTwoKeys(): iterable
    {
        foreach (self::keyAgreementAlgorithms() as [$alg]) {
            foreach ([['X25519', 'P-256'], ['Ed25519', 'P-256'], ['P-256', 'X25519'], ['Ed25519', 'X25519']] as [$sender, $recipient]) {
                yield $alg . ', ' . $sender . ' to ' . $recipient => [$alg, $sender, $recipient];
            }
        }
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function algorithmsAndCurves(): iterable
    {
        foreach (self::ALGORITHMS as $alg) {
            foreach (self::curves() as [$crv]) {
                yield $alg . ', ' . $crv => [$alg, $crv];
            }
        }
    }

    private static function key(string $crv, string $owner): JWK
    {
        return new JWK(self::KEYS[$crv][$owner]);
    }

    /**
     * A private key of another type or curve whose "d" parameter starts with the one of the given P-256 key. The RSA
     * key is only read for that parameter: its modulus is not a real one.
     */
    private static function foreignKey(string $kind, JWK $key): JWK
    {
        $d = $key->get('d');
        static::assertIsString($d);

        return new JWK(match ($kind) {
            'RSA' => [
                'kty' => 'RSA',
                'use' => 'enc',
                'n' => Base64UrlSafe::encodeUnpadded(str_repeat("\xc3", 256)),
                'e' => 'AQAB',
                'd' => Base64UrlSafe::encodeUnpadded(Base64UrlSafe::decodeNoPadding($d) . str_repeat("\x5a", 224)),
            ],
            'P-384' => [
                'kty' => 'EC',
                'crv' => 'P-384',
                'd' => $d,
            ],
            default => [
                'd' => $d,
            ] + self::KEYS[$kind]['sender'],
        });
    }

    /**
     * @param array<string, mixed> $header
     */
    private function encrypt(string $alg, JWK $senderKey, JWK $recipientKey, array $header = []): JWE
    {
        $jwe = $this->getJWEBuilderFactory()
            ->create([$alg, 'A128GCM'])
            ->create()
            ->withPayload(self::PAYLOAD)
            ->withSharedProtectedHeader([
                'alg' => $alg,
                'enc' => 'A128GCM',
            ] + $header)
            ->withSenderKey($senderKey)
            ->addRecipient($recipientKey->toPublic())
            ->build();
        $serializerManager = $this->getJWESerializerManager();

        return $serializerManager->unserialize($serializerManager->serialize('jwe_compact', $jwe, 0));
    }

    /**
     * @param JWK[] $keys
     */
    private function decrypt(string $alg, JWE $jwe, array $keys, JWK $senderKey): ?string
    {
        $jwk = null;
        $decrypted = $this->getJWEDecrypterFactory()
            ->create([$alg, 'A128GCM'])
            ->decryptUsingKeySet($jwe, new JWKSet($keys), 0, $jwk, $senderKey);

        return $decrypted ? $jwe->getPayload() : null;
    }
}
