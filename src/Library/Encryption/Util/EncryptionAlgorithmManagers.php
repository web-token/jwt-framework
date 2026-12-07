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

/**
 * The two algorithm managers the JWE builder and the JWE decrypter work with: the one with the key encryption
 * algorithms and the one with the content encryption algorithms, checked as they are given or extracted from a single
 * manager by the factories.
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
     * Checks the two managers given to the builder or the decrypter.
     *
     * @throws InvalidArgumentException if one of the two managers contains an algorithm of another kind
     */
    public static function check(
        AlgorithmManager $keyEncryptionAlgorithmManager,
        AlgorithmManager $contentEncryptionAlgorithmManager,
        string $caller
    ): self {
        self::checkKind($keyEncryptionAlgorithmManager, KeyEncryptionAlgorithm::class, 'key encryption', $caller);
        self::checkKind(
            $contentEncryptionAlgorithmManager,
            ContentEncryptionAlgorithm::class,
            'content encryption',
            $caller
        );

        return new self($keyEncryptionAlgorithmManager, $contentEncryptionAlgorithmManager);
    }

    /**
     * Splits the given manager. The caller is the class the manager was given to; it is only used to report the
     * algorithms that are neither key encryption nor content encryption algorithms.
     *
     * Those algorithms are rejected: dropping them would turn a misconfiguration into an "algorithm not supported"
     * error much later.
     *
     * @throws InvalidArgumentException if the manager contains an algorithm that is neither a key encryption nor a
     *                                  content encryption algorithm
     */
    public static function split(AlgorithmManager $algorithmManager, string $caller): self
    {
        $keyEncryptionAlgorithms = [];
        $contentEncryptionAlgorithms = [];
        $rejected = [];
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
                $rejected[] = $name;
            }
        }
        if (count($rejected) !== 0) {
            throw new InvalidArgumentException(sprintf(
                'The algorithm manager given to "%s" contains algorithms that are neither key encryption nor content encryption algorithms: %s.',
                $caller,
                implode(', ', $rejected)
            ));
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
