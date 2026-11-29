<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit\Application;

use Clavia\Sdk\Application\InMemorySessionStore;
use Clavia\Sdk\Application\SessionIndex;
use Clavia\Sdk\Application\SessionStore;
use Override;
use Psr\Clock\ClockInterface;

/** An in-memory session store that records what it was asked to create. */
final class RecordingSessionStore implements SessionStore
{
    /** @var list<array{key: string, ttl: int, sid: string|null, sub: string}> */
    public array $created = [];

    private readonly InMemorySessionStore $store;

    public function __construct(ClockInterface $clock)
    {
        $this->store = InMemorySessionStore::forDevelopment($clock);
    }

    #[Override]
    public function create(string $key, string $record, int $ttl, SessionIndex $index): void
    {
        $this->created[] = ['key' => $key, 'ttl' => $ttl, 'sid' => $index->sid, 'sub' => $index->sub];
        $this->store->create($key, $record, $ttl, $index);
    }

    #[Override]
    public function read(string $key): ?string
    {
        return $this->store->read($key);
    }

    #[Override]
    public function save(string $key, string $record, int $ttl): void
    {
        $this->store->save($key, $record, $ttl);
    }

    #[Override]
    public function destroy(string $key): ?string
    {
        return $this->store->destroy($key);
    }

    #[Override]
    public function destroyBySid(string $sid): int
    {
        return $this->store->destroyBySid($sid);
    }

    #[Override]
    public function destroyBySubject(string $sub): int
    {
        return $this->store->destroyBySubject($sub);
    }

    #[Override]
    public function exclusively(string $key, callable $work): mixed
    {
        return $this->store->exclusively($key, $work);
    }
}
