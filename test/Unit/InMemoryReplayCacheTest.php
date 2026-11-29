<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit;

use Clavia\Sdk\InMemoryReplayCache;
use Clavia\Sdk\ReplayCache;
use Clavia\Sdk\Test\Unit\Fake\FakeClock;
use Clavia\Sdk\Testing\ReplayCacheContract;
use Override;

final class InMemoryReplayCacheTest extends ReplayCacheContract
{
    private FakeClock $clock;

    #[Override]
    protected function setUp(): void
    {
        $this->clock = new FakeClock();
    }

    #[Override]
    protected function replayCache(): ReplayCache
    {
        return InMemoryReplayCache::forDevelopment($this->clock);
    }

    #[Override]
    protected function wait(int $seconds): void
    {
        $this->clock->advance($seconds);
    }
}
