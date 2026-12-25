<?php

declare(strict_types=1);

namespace G\Password\Tests\Support;

use G\Password\Support\SecureRandom;
use PHPUnit\Framework\TestCase;

final class SecureRandomTest extends TestCase
{
    /** Enough draws for a missing value to be practically impossible (below 1e-50). */
    private const int DRAWS = 1000;

    public function testEveryValueOfTheRangeCanBeDrawn(): void
    {
        $drawn = [];
        for ($i = 0; $i < self::DRAWS; $i++) {
            $drawn[SecureRandom::int(4)] = true;
        }
        ksort($drawn);

        $this->assertSame([0, 1, 2, 3], array_keys($drawn));
        $this->assertSame(0, SecureRandom::int(1));
    }

    public function testEmptyRangeIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        SecureRandom::int(0);
    }

    public function testShuffleReachesEveryOrderAndKeepsEveryItem(): void
    {
        $orders = [];
        for ($i = 0; $i < self::DRAWS; $i++) {
            $items = ['a', 'b', 'c'];
            SecureRandom::shuffle($items);
            $orders[implode('', $items)] = true;
        }
        ksort($orders);

        $this->assertSame(['abc', 'acb', 'bac', 'bca', 'cab', 'cba'], array_keys($orders));
    }
}
