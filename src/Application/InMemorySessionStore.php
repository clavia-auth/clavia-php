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
use LogicException;
use Override;
use Psr\Clock\ClockInterface;

use function array_keys;
use function sprintf;

/**
 * A {@see SessionStore} in this process's memory, for tests and a single development process. It is made by
 * {@see InMemorySessionStore::forDevelopment()} only: its sessions die with the process (under PHP-FPM, with the
 * request), and its lock serialises nothing across processes. In production, use `Redis\RedisSessionStore`.
 *
 * Example:
 *
 * ```php
 * $sessions = InMemorySessionStore::forDevelopment();
 * ```
 */
final class InMemorySessionStore implements SessionStore
{
    /** @var array<string, array{record: string, until: int, index: SessionIndex}> */
    private array $sessions = [];

    /** @var array<string, true> the keys whose lock this process holds */
    private array $held = [];

    private function __construct(private readonly ClockInterface $clock)
    {
    }

    public static function forDevelopment(?ClockInterface $clock = null): self
    {
        return new self($clock ?? new SystemClock());
    }

    #[Override]
    public function create(string $key, string $record, int $ttl, SessionIndex $index): void
    {
        $this->sessions[$key] = ['record' => $record, 'until' => $this->now() + $ttl, 'index' => $index];
    }

    #[Override]
    public function read(string $key): ?string
    {
        return $this->live($key)['record'] ?? null;
    }

    #[Override]
    public function save(string $key, string $record, int $ttl): void
    {
        $entry = $this->live($key);
        if ($entry !== null) {
            $this->sessions[$key] = [
                'record' => $record,
                'until' => $this->now() + $ttl,
                'index' => $entry['index'],
            ];
        }
    }

    #[Override]
    public function destroy(string $key): ?string
    {
        $entry = $this->live($key);
        unset($this->sessions[$key]);

        return $entry['record'] ?? null;
    }

    #[Override]
    public function destroyBySid(string $sid): int
    {
        return $this->destroyWhere(static fn (SessionIndex $index): bool => $index->sid === $sid);
    }

    #[Override]
    public function destroyBySubject(string $sub): int
    {
        return $this->destroyWhere(static fn (SessionIndex $index): bool => $index->sub === $sub);
    }

    #[Override]
    public function exclusively(string $key, callable $work): mixed
    {
        if (isset($this->held[$key])) {
            throw new LogicException(sprintf('This process already holds the lock of session %s.', $key));
        }
        $this->held[$key] = true;
        try {
            return $work();
        } finally {
            unset($this->held[$key]);
        }
    }

    /** @return array{record: string, until: int, index: SessionIndex}|null */
    private function live(string $key): ?array
    {
        $entry = $this->sessions[$key] ?? null;
        if ($entry !== null && $entry['until'] <= $this->now()) {
            unset($this->sessions[$key]);

            return null;
        }

        return $entry;
    }

    /** @param callable(SessionIndex): bool $matches */
    private function destroyWhere(callable $matches): int
    {
        $count = 0;
        foreach (array_keys($this->sessions) as $key) {
            $entry = $this->live($key);
            if ($entry !== null && $matches($entry['index'])) {
                unset($this->sessions[$key]);
                ++$count;
            }
        }

        return $count;
    }

    private function now(): int
    {
        return $this->clock->now()->getTimestamp();
    }
}
