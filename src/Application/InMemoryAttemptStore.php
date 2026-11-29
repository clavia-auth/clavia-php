<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Application;

use Clavia\Sdk\Internal\SystemClock;
use Override;
use Psr\Clock\ClockInterface;

/**
 * An {@see AttemptStore} in this process's memory, for tests and a single development process. It is made by
 * {@see InMemoryAttemptStore::forDevelopment()} only: under PHP-FPM a process's memory lasts one request, so a
 * callback would never find its attempt. In production, use `Redis\RedisAttemptStore`.
 *
 * Example:
 *
 * ```php
 * $attempts = InMemoryAttemptStore::forDevelopment();
 * ```
 */
final class InMemoryAttemptStore implements AttemptStore
{
    /** @var array<string, array{record: string, until: int}> */
    private array $attempts = [];

    private function __construct(private readonly ClockInterface $clock)
    {
    }

    public static function forDevelopment(?ClockInterface $clock = null): self
    {
        return new self($clock ?? new SystemClock());
    }

    #[Override]
    public function put(string $record, string $state, int $ttl): void
    {
        $this->attempts[$state] = ['record' => $record, 'until' => $this->clock->now()->getTimestamp() + $ttl];
    }

    #[Override]
    public function take(string $state): ?string
    {
        $entry = $this->attempts[$state] ?? null;
        unset($this->attempts[$state]);

        return $entry !== null && $entry['until'] > $this->clock->now()->getTimestamp() ? $entry['record'] : null;
    }
}
