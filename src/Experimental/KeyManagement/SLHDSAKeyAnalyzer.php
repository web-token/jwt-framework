<?php

declare(strict_types=1);

namespace Jose\Experimental\KeyManagement;

use InvalidArgumentException;
use Jose\Component\Core\JWK;
use Jose\Component\KeyManagement\Analyzer\KeyAnalyzer;
use Jose\Component\KeyManagement\Analyzer\Message;
use Jose\Component\KeyManagement\Analyzer\MessageBag;
use Override;
use function is_string;

/**
 * Checks the draft SLH-DSA AKP representation without requiring a crypto backend.
 */
final readonly class SLHDSAKeyAnalyzer implements KeyAnalyzer
{
    #[Override]
    public function analyze(JWK $jwk, MessageBag $bag): void
    {
        $algorithm = $jwk->find('alg');
        if ($jwk->find('kty') !== 'AKP' || ! is_string($algorithm) || ! isset(SLHDSAKey::HASHES[$algorithm])) {
            return;
        }
        try {
            SLHDSAKey::checkKey($jwk, $algorithm);
        } catch (InvalidArgumentException $e) {
            $bag->add(Message::high($e->getMessage()));
        }
    }
}
