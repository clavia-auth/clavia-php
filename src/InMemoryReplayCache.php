<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk;

use Clavia\Sdk\Internal\SystemClock;
use Override;
use Psr\Clock\ClockInterface;

/**
 * A {@see ReplayCache} in this process's memory, for tests and a single development process. It is made by
 * {@see InMemoryReplayCache::forDevelopment()} only: under PHP-FPM a process's memory lasts one request, so it would
 * remember nothing and let every replay through. In production, use {@see Redis\RedisReplayCache}.
 *
 * Example:
 *
 * ```php
 * $replays = InMemoryReplayCache::forDevelopment();
 * ```
 */
final class InMemoryReplayCache implements ReplayCache
{
    /** @var array<string, int> each key, and when it is forgotten */
    private array $until = [];

    private function __construct(private readonly ClockInterface $clock)
    {
    }

    public static function forDevelopment(?ClockInterface $clock = null): self
    {
        return new self($clock ?? new SystemClock());
    }

    #[Override]
    public function claim(string $key, int $ttl): bool
    {
        $now = $this->clock->now()->getTimestamp();
        foreach ($this->until as $seen => $until) {
            if ($until <= $now) {
                unset($this->until[$seen]);
            }
        }
        if (isset($this->until[$key])) {
            return false;
        }
        $this->until[$key] = $now + $ttl;

        return true;
    }
}
