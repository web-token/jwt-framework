<?php

declare(strict_types=1);

namespace Jose\Experimental\Signature;

use Override;

final readonly class SLHDSASHAKE128s extends SLHDSA
{
    #[Override]
    public function name(): string
    {
        return 'SLH-DSA-SHAKE-128s';
    }
}
