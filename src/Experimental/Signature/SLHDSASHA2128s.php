<?php

declare(strict_types=1);

namespace Jose\Experimental\Signature;

use Override;

final readonly class SLHDSASHA2128s extends SLHDSA
{
    #[Override]
    public function name(): string
    {
        return 'SLH-DSA-SHA2-128s';
    }
}
