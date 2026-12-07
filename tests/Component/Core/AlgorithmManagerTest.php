<?php

declare(strict_types=1);

namespace Jose\Tests\Component\Core;

use Jose\Component\Core\AlgorithmManager;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * @internal
 */
final class AlgorithmManagerTest extends TestCase
{
    #[Test]
    public function theManagerIsBuiltFromTheAlgorithmsPassedToTheConstructor(): void
    {
        $algorithm = new FooAlgorithm();

        $sut = new AlgorithmManager([$algorithm]);

        static::assertTrue($sut->has('foo'));
        static::assertSame(['foo'], $sut->list());
        static::assertSame([
            'foo' => $algorithm,
        ], $sut->all());
        static::assertSame($algorithm, $sut->get('foo'));
    }

    #[Test]
    public function withReturnsANewManagerAndLeavesTheCurrentOneUntouched(): void
    {
        $sut = new AlgorithmManager([new FooAlgorithm()]);

        $new = $sut->with(new BarAlgorithm());

        static::assertNotSame($sut, $new);
        static::assertSame(['foo'], $sut->list());
        static::assertSame(['foo', 'bar'], $new->list());
    }

    #[Test]
    public function withAcceptsSeveralAlgorithmsAtOnce(): void
    {
        $sut = new AlgorithmManager([]);

        $new = $sut->with(new FooAlgorithm(), new BarAlgorithm());

        static::assertSame(['foo', 'bar'], $new->list());
    }

    #[Test]
    public function withReplacesAnAlgorithmThatHasTheSameName(): void
    {
        $replacement = new FooAlgorithm();
        $sut = new AlgorithmManager([new FooAlgorithm()]);

        $new = $sut->with($replacement);

        static::assertSame(['foo'], $new->list());
        static::assertSame($replacement, $new->get('foo'));
    }
}
