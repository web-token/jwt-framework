<?php

declare(strict_types=1);

namespace Jose\Component\Encryption\Util;

use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\Exception\InvalidArgumentException;
use Jose\Component\Encryption\Algorithm\ContentEncryptionAlgorithm;
use Jose\Component\Encryption\Algorithm\KeyEncryptionAlgorithm;
use function count;
use function implode;
use function sprintf;
use function trigger_deprecation;

/**
 * The two algorithm managers the JWE builder and the JWE decrypter work with: the one with the key encryption
 * algorithms and the one with the content encryption algorithms, given as they are or extracted from a single
 * manager.
 *
 * @internal
 */
final readonly class EncryptionAlgorithmManagers
{
    private function __construct(
        public AlgorithmManager $keyEncryption,
        public AlgorithmManager $contentEncryption
    ) {
    }

    /**
     * Reads the arguments of the constructor of the builder or the decrypter. When the second one is an algorithm
     * manager, the first one is the key encryption algorithm manager and the second one the content encryption
     * algorithm manager, as the constructors take them in 5.0.0: an algorithm of another kind in either of them is
     * rejected. Otherwise the first one is split.
     *
     * @throws InvalidArgumentException if one of the two managers contains an algorithm of another kind
     */
    public static function fromConstructorArguments(
        AlgorithmManager $algorithmManager,
        mixed $contentEncryptionAlgorithmManager,
        string $caller
    ): self {
        if (! $contentEncryptionAlgorithmManager instanceof AlgorithmManager) {
            return self::split($algorithmManager, $caller);
        }
        self::checkKind($algorithmManager, KeyEncryptionAlgorithm::class, 'key encryption', $caller);
        self::checkKind($contentEncryptionAlgorithmManager, ContentEncryptionAlgorithm::class, 'content encryption', $caller);

        return new self($algorithmManager, $contentEncryptionAlgorithmManager);
    }

    /**
     * Splits the given manager. The caller is the class the manager was given to; it is only used to report the
     * algorithms that are neither key encryption nor content encryption algorithms.
     *
     * Those algorithms are dropped, which turns a misconfiguration into an "algorithm not supported" error much later.
     * Dropping them is deprecated since 4.3.0: in 5.0.0 the builder and the decrypter will be given the two managers
     * directly and will not have to guess anything.
     */
    public static function split(AlgorithmManager $algorithmManager, string $caller): self
    {
        $keyEncryptionAlgorithms = [];
        $contentEncryptionAlgorithms = [];
        $ignored = [];
        foreach ($algorithmManager->all() as $name => $algorithm) {
            $supported = false;
            if ($algorithm instanceof KeyEncryptionAlgorithm) {
                $keyEncryptionAlgorithms[$name] = $algorithm;
                $supported = true;
            }
            if ($algorithm instanceof ContentEncryptionAlgorithm) {
                $contentEncryptionAlgorithms[$name] = $algorithm;
                $supported = true;
            }
            if (! $supported) {
                $ignored[] = $name;
            }
        }
        if (count($ignored) !== 0) {
            trigger_deprecation(
                'web-token/jwt-framework',
                '4.3.0',
                'Passing algorithms that are neither key encryption nor content encryption algorithms to "%s" is deprecated. The following algorithms are currently ignored and will be rejected in 5.0.0: %s.',
                $caller,
                implode(', ', $ignored)
            );
        }

        return new self(new AlgorithmManager($keyEncryptionAlgorithms), new AlgorithmManager(
            $contentEncryptionAlgorithms
        ));
    }

    /**
     * @param class-string $kind
     */
    private static function checkKind(AlgorithmManager $manager, string $kind, string $name, string $caller): void
    {
        $rejected = [];
        foreach ($manager->all() as $alias => $algorithm) {
            if (! $algorithm instanceof $kind) {
                $rejected[] = $alias;
            }
        }
        if (count($rejected) !== 0) {
            throw new InvalidArgumentException(sprintf(
                'The %s algorithm manager given to "%s" contains algorithms that are not %s algorithms: %s.',
                $name,
                $caller,
                $name,
                implode(', ', $rejected)
            ));
        }
    }
}
