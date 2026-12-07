<?php

declare(strict_types=1);

namespace Jose\Component\Encryption;

use Jose\Component\Core\Algorithm;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\Exception\InvalidArgumentException;
use Jose\Component\Core\Exception\InvalidHeaderParameterException;
use Jose\Component\Core\Exception\InvalidKeySetException;
use Jose\Component\Core\Exception\UnsupportedAlgorithmException;
use Jose\Component\Core\JWK;
use Jose\Component\Core\JWKSet;
use Jose\Component\Core\Util\HeaderParameterChecker;
use Jose\Component\Core\Util\InheritanceChecker;
use Jose\Component\Core\Util\KeyChecker;
use Jose\Component\Encryption\Algorithm\ContentEncryptionAlgorithm;
use Jose\Component\Encryption\Algorithm\KeyEncryption\AbstractECDHAESKW;
use Jose\Component\Encryption\Algorithm\KeyEncryption\AESGCMKW;
use Jose\Component\Encryption\Algorithm\KeyEncryption\AESKW;
use Jose\Component\Encryption\Algorithm\KeyEncryption\DirectEncryption;
use Jose\Component\Encryption\Algorithm\KeyEncryption\IntegratedEncryption;
use Jose\Component\Encryption\Algorithm\KeyEncryption\KeyAgreement;
use Jose\Component\Encryption\Algorithm\KeyEncryption\KeyAgreementWithKeyWrapping;
use Jose\Component\Encryption\Algorithm\KeyEncryption\KeyEncryption;
use Jose\Component\Encryption\Algorithm\KeyEncryption\KeyWrapping;
use Jose\Component\Encryption\Algorithm\KeyEncryption\PBES2AESKW;
use Jose\Component\Encryption\Algorithm\KeyEncryptionAlgorithm;
use Jose\Component\Encryption\Util\EncryptionAlgorithmManagers;
use SensitiveParameter;
use Throwable;
use function array_filter;
use function array_key_exists;
use function func_num_args;
use function in_array;
use function intdiv;
use function is_callable;
use function is_int;
use function is_string;
use function sprintf;
use function strlen;
use function trigger_deprecation;
use const ARRAY_FILTER_USE_KEY;

/**
 * @final The class will be final in 5.0.0: implement JWEDecrypterInterface and decorate the service instead of
 * extending it.
 */
class JWEDecrypter implements JWEDecrypterInterface
{
    private readonly AlgorithmManager $keyEncryptionAlgorithmManager;

    private readonly AlgorithmManager $contentEncryptionAlgorithmManager;

    public function __construct(AlgorithmManager $algorithmManager)
    {
        InheritanceChecker::warnIfExtended(static::class, self::class, JWEDecrypterInterface::class);
        $managers = EncryptionAlgorithmManagers::split($algorithmManager, static::class);
        $this->keyEncryptionAlgorithmManager = $managers->keyEncryption;
        $this->contentEncryptionAlgorithmManager = $managers->contentEncryption;
    }

    /**
     * Returns the key encryption algorithm manager.
     */
    public function getKeyEncryptionAlgorithmManager(): AlgorithmManager
    {
        return $this->keyEncryptionAlgorithmManager;
    }

    /**
     * Returns the content encryption algorithm manager.
     */
    public function getContentEncryptionAlgorithmManager(): AlgorithmManager
    {
        return $this->contentEncryptionAlgorithmManager;
    }

    /**
     * This method will try to decrypt the given JWE and recipient using a JWK.
     *
     * @param JWE $jwe A JWE object to decrypt
     * @param JWK $jwk The key used to decrypt the input
     * @param int $recipient The index of the recipient to decrypt
     * @param JWK|null $senderKey With a static key agreement, the public key of the sender, or the private key of the
     *                             recipient when the key used to decrypt the input is the public key of the sender
     *
     * @deprecated since 4.3.0, use "decrypt()" instead. Will be removed in 5.0.0.
     */
    public function decryptUsingKey(JWE &$jwe, JWK $jwk, int $recipient, ?JWK $senderKey = null): bool
    {
        trigger_deprecation(
            'web-token/jwt-framework',
            '4.3.0',
            'The method "%s::decryptUsingKey()" is deprecated and will be removed in 5.0.0. Please use "%s::decrypt()" instead: it returns a "%s" object that carries the decrypted JWE instead of replacing the variable of the caller.',
            self::class,
            self::class,
            DecryptionResult::class
        );
        $jwkset = new JWKSet([$jwk]);
        $successJwk = null;

        return $this->decryptUsingKeySet($jwe, $jwkset, $recipient, $successJwk, $senderKey);
    }

    /**
     * This method will try to decrypt the given JWE and recipient using a JWKSet.
     *
     * A callable is accepted as an additional argument to observe the failures met while trying the keys. That argument
     * is not part of the signature and is read with func_num_args()/func_get_arg(5), so that the objects decorating
     * this one remain compatible.
     *
     * @param JWE $jwe A JWE object to decrypt
     * @param JWKSet $jwkset The key set used to decrypt the input
     * @param int $recipient The index of the recipient to decrypt
     * @param JWK|null $jwk The key used to decrypt the token in case of success
     * @param JWK|null $senderKey With a static key agreement, the public key of the sender, or the private key of the
     *                             recipient when the key set holds the public keys of the senders
     *
     * @deprecated since 4.3.0, use "decrypt()" instead. Will be removed in 5.0.0.
     */
    public function decryptUsingKeySet(
        JWE &$jwe,
        JWKSet $jwkset,
        int $recipient,
        ?JWK &$jwk = null,
        ?JWK $senderKey = null
    ): bool {
        trigger_deprecation(
            'web-token/jwt-framework',
            '4.3.0',
            'The method "%s::decryptUsingKeySet()" is deprecated and will be removed in 5.0.0. Please use "%s::decrypt()" instead: it returns a "%s" object that carries the decrypted JWE and the key instead of replacing the variables of the caller.',
            self::class,
            self::class,
            DecryptionResult::class
        );
        $onError = func_num_args() >= 6 ? func_get_arg(5) : null;
        if (! is_callable($onError)) {
            $onError = null;
        }
        $result = $this->decrypt($jwe, $jwkset, $recipient, $senderKey, $onError);
        if (! $result->isDecrypted()) {
            return false;
        }
        $jwe = $result->getJwe();
        $successJwk = $result->getKey();
        if ($successJwk !== null) {
            $jwk = $successJwk;
        }

        return true;
    }

    /**
     * This method will try to decrypt the given recipient of the given JWE using a key or a key set. The decrypted JWE
     * and the key that decrypted it are carried by the returned result: JWE objects are immutable, so the JWE given to
     * this method is left untouched.
     *
     * A key that cannot be used, or that does not decrypt the recipient, does not abort the decryption: the next key of
     * the key set is tried and the reason of the failure is otherwise lost. The optional callable is called with every
     * discarded Throwable, so that those failures can be observed.
     *
     * @param JWE $jwe A JWE object to decrypt
     * @param JWK|JWKSet $keys The recipient will be decrypted using that key or the keys in that key set
     * @param int $recipientIndex The index of the recipient to decrypt
     * @param JWK|null $senderKey With a static key agreement, the public key of the sender, or the private key of the
     *                             recipient when the keys are the public keys of the senders
     * @param (callable(Throwable): void)|null $onError Called with every failure met while trying the keys
     */
    public function decrypt(
        JWE $jwe,
        JWK|JWKSet $keys,
        int $recipientIndex,
        ?JWK $senderKey = null,
        ?callable $onError = null
    ): DecryptionResult {
        $jwkset = $keys instanceof JWK ? new JWKSet([$keys]) : $keys;
        if ($jwkset->count() === 0) {
            throw new InvalidKeySetException('No key in the key set.');
        }
        if ($jwe->getPayload() !== null) {
            return DecryptionResult::success($jwe, $recipientIndex, null);
        }
        if ($jwe->countRecipients() === 0) {
            throw new InvalidArgumentException('The JWE does not contain any recipient.');
        }

        return $this->decryptRecipientKey($jwe, $jwkset, $recipientIndex, $senderKey, $onError)
            ?? DecryptionResult::failure($jwe, $recipientIndex);
    }

    /**
     * The header parameter names of the shared protected header, the shared unprotected header and the
     * per-recipient header must be disjoint (RFC 7516 section 7.2.1), as enforced by the JWEBuilder when the
     * token is created. Otherwise an unprotected parameter is able to redefine a protected one. The headers
     * are then merged in the same order as the JWEBuilder does, so that the protected header always wins.
     *
     * The shared unprotected header is never a valid source for "alg" and "enc": it is not covered by the
     * AAD and, unlike the per-recipient header, nothing requires those parameters to be located there.
     *
     * @param (callable(Throwable): void)|null $onError
     */
    private function decryptRecipientKey(
        JWE $jwe,
        JWKSet $jwkset,
        int $i,
        ?JWK $senderKey = null,
        ?callable $onError = null
    ): ?DecryptionResult {
        $recipient = $jwe->getRecipient($i);
        $sharedProtectedHeader = $jwe->getSharedProtectedHeader();
        $sharedHeader = $jwe->getSharedHeader();
        $recipientHeader = $recipient->getHeader();

        HeaderParameterChecker::checkDuplicates($sharedProtectedHeader, $sharedHeader);
        HeaderParameterChecker::checkDuplicates($sharedProtectedHeader, $recipientHeader);
        HeaderParameterChecker::checkDuplicates($sharedHeader, $recipientHeader);

        $completeHeader = array_merge($sharedHeader, $recipientHeader, $sharedProtectedHeader);
        $protectedAndRecipientHeader = array_merge($recipientHeader, $sharedProtectedHeader);
        $integratedEncryptionAlgorithm = $this->findIntegratedEncryptionAlgorithm($protectedAndRecipientHeader);
        if ($integratedEncryptionAlgorithm !== null) {
            return $this->decryptWithIntegratedEncryption(
                $jwe,
                $jwkset,
                $i,
                $integratedEncryptionAlgorithm,
                $senderKey,
                array_filter($completeHeader, is_string(...), ARRAY_FILTER_USE_KEY),
                $onError
            );
        }
        $this->checkCompleteHeader($completeHeader);

        $key_encryption_algorithm = $this->getKeyEncryptionAlgorithm($protectedAndRecipientHeader);
        $content_encryption_algorithm = $this->getContentEncryptionAlgorithm($protectedAndRecipientHeader);

        $this->checkIvSize($jwe->getIV(), $content_encryption_algorithm->getIVSize());

        $iterations = 0;
        foreach ($jwkset->all() as $recipientKey) {
            try {
                if ($key_encryption_algorithm instanceof KeyAgreement
                    || $key_encryption_algorithm instanceof KeyAgreementWithKeyWrapping) {
                    KeyChecker::checkKeyAgreementKeyUsage($recipientKey, 'decryption');
                } else {
                    KeyChecker::checkKeyUsage($recipientKey, 'decryption');
                }
                if ($key_encryption_algorithm->name() !== 'dir') {
                    KeyChecker::checkKeyAlgorithm($recipientKey, $key_encryption_algorithm->name());
                } else {
                    KeyChecker::checkKeyAlgorithm($recipientKey, $content_encryption_algorithm->name());
                }
                $this->checkIterationCount($key_encryption_algorithm, $completeHeader, $jwe->countRecipients());
                $iterations = $this->countIterations(
                    $key_encryption_algorithm,
                    $recipientKey,
                    $completeHeader,
                    $jwe->countRecipients(),
                    $iterations
                );
                $cek = $this->decryptCEK(
                    $key_encryption_algorithm,
                    $content_encryption_algorithm,
                    $recipientKey,
                    $senderKey,
                    $recipient,
                    $completeHeader
                );
                $this->checkCekSize($cek, $key_encryption_algorithm, $content_encryption_algorithm);
                $payload = $this->decryptPayload($jwe, $cek, $content_encryption_algorithm);
            } catch (Throwable $throwable) {
                if ($onError !== null) {
                    $onError($throwable);
                }

                continue;
            }
            $this->deprecateLongerDirectKey($cek, $key_encryption_algorithm, $content_encryption_algorithm);
            $this->deprecateDirectKeyNotAllowedToDecrypt($recipientKey, $key_encryption_algorithm);
            $this->deprecateDirectEncryptionWithEmptyAAD($jwe, $key_encryption_algorithm);

            return DecryptionResult::success($jwe->withPayload($payload), $i, $recipientKey);
        }

        return null;
    }

    /**
     * The Integrated Encryption algorithm designated by "alg", if any. Only the protected header and the recipient
     * header are read, as for the other key management modes.
     *
     * @param array<mixed> $header
     */
    private function findIntegratedEncryptionAlgorithm(array $header): ?IntegratedEncryption
    {
        $alg = $header['alg'] ?? null;
        if (! is_string($alg) || ! $this->keyEncryptionAlgorithmManager->has($alg)) {
            return null;
        }
        $algorithm = $this->keyEncryptionAlgorithmManager->get($alg);

        return $algorithm instanceof IntegratedEncryption ? $algorithm : null;
    }

    /**
     * Integrated Encryption (draft-ietf-jose-hpke-encrypt section 7.2): a JWE with more than one recipient, an "enc"
     * header parameter, an "alg" header parameter outside the protected header, an IV, a tag or no encrypted key is
     * rejected whatever the key. The keys are then tried in turn, as for the other key management modes, and the
     * algorithm decrypts the payload itself. The header parameter names are strings: a member decoded with an
     * integer key cannot be one and is left out of the complete header given to the algorithm.
     *
     * @param array<string, mixed> $completeHeader
     * @param (callable(Throwable): void)|null $onError
     */
    private function decryptWithIntegratedEncryption(
        JWE $jwe,
        JWKSet $jwkset,
        int $i,
        IntegratedEncryption $algorithm,
        ?JWK $senderKey,
        array $completeHeader,
        ?callable $onError
    ): ?DecryptionResult {
        if ($jwe->countRecipients() !== 1) {
            throw new InvalidArgumentException(sprintf(
                'The algorithm "%s" encrypts the content for a single recipient.',
                $algorithm->name()
            ));
        }
        if (array_key_exists('enc', $completeHeader)) {
            throw new InvalidHeaderParameterException(sprintf(
                'The header parameter "enc" shall not be set with the algorithm "%s".',
                $algorithm->name()
            ));
        }
        if (($jwe->getSharedProtectedHeader()['alg'] ?? null) !== $algorithm->name()) {
            throw new InvalidHeaderParameterException(sprintf(
                'The header parameter "alg" shall be set in the protected header with the algorithm "%s".',
                $algorithm->name()
            ));
        }
        if (($jwe->getIV() ?? '') !== '' || ($jwe->getTag() ?? '') !== '') {
            throw new InvalidArgumentException(sprintf(
                'The IV and the authentication tag shall be empty with the algorithm "%s".',
                $algorithm->name()
            ));
        }
        $encryptedKey = $jwe->getRecipient($i)
            ->getEncryptedKey();
        if ($encryptedKey === null || $encryptedKey === '') {
            throw new InvalidArgumentException('The encrypted key is missing.');
        }

        foreach ($jwkset->all() as $recipientKey) {
            try {
                KeyChecker::checkKeyUsage($recipientKey, 'decryption');
                KeyChecker::checkKeyAlgorithm($recipientKey, $algorithm->name());
                $payload = $algorithm->decryptPayload(
                    $recipientKey,
                    $senderKey,
                    $encryptedKey,
                    $jwe->getCiphertext() ?? '',
                    $jwe->getAAD(),
                    $jwe->getEncodedSharedProtectedHeader(),
                    $completeHeader
                );

                return DecryptionResult::success($jwe->withPayload($payload), $i, $recipientKey);
            } catch (Throwable $throwable) {
                if ($onError !== null) {
                    $onError($throwable);
                }

                continue;
            }
        }

        return null;
    }

    /**
     * Only the key that decrypted the token is reported: a key set may hold longer keys meant for other algorithms.
     */
    private function deprecateLongerDirectKey(
        #[SensitiveParameter]
        string $cek,
        KeyEncryptionAlgorithm $keyEncryptionAlgorithm,
        ContentEncryptionAlgorithm $algorithm
    ): void {
        if (! $keyEncryptionAlgorithm instanceof DirectEncryption || strlen($cek) * 8 <= $algorithm->getCEKSize()) {
            return;
        }
        trigger_deprecation(
            'web-token/jwt-library',
            '4.3.0',
            'Using a "dir" key of %d bits with "%s" is deprecated and will not be possible in 5.0.0: the key must have exactly %d bits.',
            strlen($cek) * 8,
            $algorithm->name(),
            $algorithm->getCEKSize()
        );
    }

    /**
     * Only the key that decrypted the token is reported: a key set may hold keys restricted to other algorithms.
     */
    private function deprecateDirectKeyNotAllowedToDecrypt(
        JWK $key,
        KeyEncryptionAlgorithm $keyEncryptionAlgorithm
    ): void {
        if (! $keyEncryptionAlgorithm instanceof DirectEncryption || KeyChecker::allowsOperation($key, 'decrypt')) {
            return;
        }
        trigger_deprecation(
            'web-token/jwt-library',
            '4.3.0',
            'Using a "%s" key whose "key_ops" parameter does not contain "decrypt" is deprecated and will not be possible in 5.0.0: the key decrypts the content.',
            $keyEncryptionAlgorithm->name()
        );
    }

    /**
     * A key obtained by key agreement is checked like a decrypted or unwrapped one, and a direct key must be at least
     * that long: the content encryption algorithms pad a short key with zero bytes instead of rejecting it.
     */
    private function checkCekSize(
        #[SensitiveParameter]
        string $cek,
        KeyEncryptionAlgorithm $keyEncryptionAlgorithm,
        ContentEncryptionAlgorithm $algorithm
    ): void {
        $cekSize = strlen($cek) * 8;
        if ($keyEncryptionAlgorithm instanceof DirectEncryption && $cekSize > $algorithm->getCEKSize()) {
            return;
        }
        if ($cekSize !== $algorithm->getCEKSize()) {
            throw new InvalidArgumentException('Invalid CEK size');
        }
    }

    /**
     * AES Key Wrap adds 64 bits to the key it wraps. AES-GCM key wrapping adds nothing, its authentication tag being
     * the "tag" header parameter. Any other size is rejected before the key derivation, the key agreement and the
     * unwrapping, which processes the whole encrypted key before checking its integrity, once per key of the key set.
     */
    private function checkWrappedKeySize(
        KeyEncryptionAlgorithm $keyEncryptionAlgorithm,
        Recipient $recipient,
        ContentEncryptionAlgorithm $contentEncryptionAlgorithm
    ): void {
        $addedSize = match (true) {
            $keyEncryptionAlgorithm instanceof AESGCMKW => 0,
            $keyEncryptionAlgorithm instanceof AESKW,
            $keyEncryptionAlgorithm instanceof PBES2AESKW,
            $keyEncryptionAlgorithm instanceof AbstractECDHAESKW => 64,
            default => null,
        };
        if ($addedSize === null) {
            return;
        }
        if (strlen($recipient->getEncryptedKey() ?? '') * 8 !== $contentEncryptionAlgorithm->getCEKSize() + $addedSize) {
            throw new InvalidArgumentException('Invalid encrypted key size');
        }
    }

    /**
     * The recipients of a token share the iteration count cap of PBES2: one token cannot request more key derivation
     * work than a single recipient at the cap.
     *
     * @param array<mixed> $completeHeader
     */
    private function checkIterationCount(
        KeyEncryptionAlgorithm $keyEncryptionAlgorithm,
        array $completeHeader,
        int $recipientCount
    ): void {
        if (! $keyEncryptionAlgorithm instanceof PBES2AESKW) {
            return;
        }
        $maxCount = intdiv($keyEncryptionAlgorithm->getMaxCount(), $recipientCount);
        $count = $completeHeader['p2c'] ?? null;
        if (is_int($count) && $count > $maxCount) {
            throw new InvalidArgumentException(sprintf(
                'The header parameter "p2c" is too large. The maximum allowed value is %d.',
                $maxCount
            ));
        }
    }

    /**
     * The keys of a key set are tried one after the other, and each password is derived with the iteration count of
     * the token: a recipient at the cap costs as many derivations as the key set holds passwords. From 5.0.0, the
     * passwords tried for a recipient share its part of the cap, and the ones beyond it are not tried. Only the keys
     * that are derived are counted: keys of another type, and keys rejected for their usage or their algorithm, are not.
     *
     * @param array<mixed> $completeHeader
     */
    private function countIterations(
        KeyEncryptionAlgorithm $keyEncryptionAlgorithm,
        JWK $key,
        array $completeHeader,
        int $recipientCount,
        int $iterations
    ): int {
        $count = $completeHeader['p2c'] ?? null;
        if (! $keyEncryptionAlgorithm instanceof PBES2AESKW
            || ! is_int($count)
            || ! in_array($key->get('kty'), $keyEncryptionAlgorithm->allowedKeyTypes(), true)
        ) {
            return $iterations;
        }
        $maxCount = intdiv($keyEncryptionAlgorithm->getMaxCount(), $recipientCount);
        if ($iterations <= $maxCount && $iterations + $count > $maxCount) {
            trigger_deprecation(
                'web-token/jwt-library',
                '4.3.0',
                'Trying more than %d iterations of "%s" in total with the keys of a key set for one recipient is deprecated: from 5.0.0, the keys share the maximum iteration count of the algorithm and the next ones are not tried. Raise that maximum to keep trying them.',
                $maxCount,
                $keyEncryptionAlgorithm->name()
            );
        }

        return $iterations + $count;
    }

    private function checkIvSize(?string $iv, int $requiredIvSize): void
    {
        if ($iv === null && $requiredIvSize !== 0) {
            throw new InvalidArgumentException('Invalid IV size');
        }
        if (is_string($iv) && strlen($iv) !== $requiredIvSize / 8) {
            throw new InvalidArgumentException('Invalid IV size');
        }
    }

    private function decryptCEK(
        Algorithm $key_encryption_algorithm,
        ContentEncryptionAlgorithm $content_encryption_algorithm,
        JWK $recipientKey,
        ?JWK $senderKey,
        Recipient $recipient,
        array $completeHeader
    ): string {
        if ($key_encryption_algorithm instanceof DirectEncryption) {
            $this->checkEncryptedKeyIsEmpty($recipient);

            return $key_encryption_algorithm->getCEK($recipientKey);
        }
        if ($key_encryption_algorithm instanceof KeyAgreement) {
            $this->checkEncryptedKeyIsEmpty($recipient);

            return $key_encryption_algorithm->getAgreementKey(
                $content_encryption_algorithm->getCEKSize(),
                $content_encryption_algorithm->name(),
                $recipientKey,
                $senderKey,
                $completeHeader
            );
        }
        if ($key_encryption_algorithm instanceof KeyAgreementWithKeyWrapping) {
            $this->checkWrappedKeySize($key_encryption_algorithm, $recipient, $content_encryption_algorithm);

            return $key_encryption_algorithm->unwrapAgreementKey(
                $recipientKey,
                $senderKey,
                $recipient->getEncryptedKey() ?? '',
                $content_encryption_algorithm->getCEKSize(),
                $completeHeader
            );
        }
        // The size of the key expected by the content encryption algorithm is passed as an additional
        // argument. It is not part of the interfaces yet (it will be in 5.0.0): implementations that do not
        // expect it simply ignore it, the others read it with func_num_args()/func_get_arg(3).
        if ($key_encryption_algorithm instanceof KeyEncryption) {
            // @phpstan-ignore arguments.count (the fourth argument will be part of the interface in 5.0.0)
            return $key_encryption_algorithm->decryptKey(
                $recipientKey,
                $recipient->getEncryptedKey() ?? '',
                $completeHeader,
                $content_encryption_algorithm->getCEKSize()
            );
        }
        if ($key_encryption_algorithm instanceof KeyWrapping) {
            $this->checkWrappedKeySize($key_encryption_algorithm, $recipient, $content_encryption_algorithm);
            // @phpstan-ignore arguments.count (the fourth argument will be part of the interface in 5.0.0)
            return $key_encryption_algorithm->unwrapKey(
                $recipientKey,
                $recipient->getEncryptedKey() ?? '',
                $completeHeader,
                $content_encryption_algorithm->getCEKSize()
            );
        }

        throw new UnsupportedAlgorithmException('Unsupported CEK generation');
    }

    /**
     * Direct encryption and direct key agreement transport no key (RFC 7516, section 5.2, step 10). The authentication
     * tag does not cover the encrypted key, so nothing else rejects a token in which it was filled.
     */
    private function checkEncryptedKeyIsEmpty(Recipient $recipient): void
    {
        if (($recipient->getEncryptedKey() ?? '') !== '') {
            throw new InvalidArgumentException(
                'The encrypted key must be empty with direct encryption or direct key agreement.'
            );
        }
    }

    /**
     * Without a protected header and without "aad", the content of a "dir" JWE is encrypted with an empty AAD, as AES-GCM
     * key wrapping encrypts a CEK: the encrypted key of an A*GCMKW token is then a valid content under the same key.
     */
    private function deprecateDirectEncryptionWithEmptyAAD(JWE $jwe, KeyEncryptionAlgorithm $keyEncryptionAlgorithm): void
    {
        if (! $keyEncryptionAlgorithm instanceof DirectEncryption
            || $jwe->getEncodedSharedProtectedHeader() !== ''
            || $jwe->getAAD() !== null) {
            return;
        }
        trigger_deprecation(
            'web-token/jwt-library',
            '4.3.0',
            'Decrypting a "dir" JWE that has neither a protected header nor additional authenticated data is deprecated and will not be possible in 5.0.0: encrypt it again with "alg" and "enc" in the protected header.'
        );
    }

    private function decryptPayload(
        JWE $jwe,
        #[SensitiveParameter]
        string $cek,
        ContentEncryptionAlgorithm $content_encryption_algorithm,
    ): string {
        return $content_encryption_algorithm->decryptContent(
            $jwe->getCiphertext() ?? '',
            $cek,
            $jwe->getIV() ?? '',
            $jwe->getAAD(),
            $jwe->getEncodedSharedProtectedHeader(),
            $jwe->getTag() ?? ''
        );
    }

    private function checkCompleteHeader(array $completeHeaders): void
    {
        foreach (['enc', 'alg'] as $key) {
            if (! isset($completeHeaders[$key])) {
                throw new InvalidHeaderParameterException(sprintf("Parameter '%s' is missing.", $key));
            }
        }
    }

    private function getKeyEncryptionAlgorithm(array $header): KeyEncryptionAlgorithm
    {
        $alg = $header['alg'] ?? null;
        if (! is_string($alg) || $alg === '') {
            throw new InvalidArgumentException(
                'The "alg" parameter must be a non-empty string set in the protected header or in the recipient header.'
            );
        }
        $key_encryption_algorithm = $this->keyEncryptionAlgorithmManager->get($alg);
        if (! $key_encryption_algorithm instanceof KeyEncryptionAlgorithm) {
            throw new InvalidArgumentException(sprintf(
                'The key encryption algorithm "%s" is not supported or does not implement KeyEncryptionAlgorithm interface.',
                $alg
            ));
        }

        return $key_encryption_algorithm;
    }

    private function getContentEncryptionAlgorithm(array $header): ContentEncryptionAlgorithm
    {
        $enc = $header['enc'] ?? null;
        if (! is_string($enc) || $enc === '') {
            throw new InvalidArgumentException(
                'The "enc" parameter must be a non-empty string set in the protected header or in the recipient header.'
            );
        }
        $content_encryption_algorithm = $this->contentEncryptionAlgorithmManager->get($enc);
        if (! $content_encryption_algorithm instanceof ContentEncryptionAlgorithm) {
            throw new UnsupportedAlgorithmException(sprintf(
                'The content encryption algorithm "%s" is not supported or does not implement the ContentEncryption interface.',
                $enc
            ));
        }

        return $content_encryption_algorithm;
    }
}
