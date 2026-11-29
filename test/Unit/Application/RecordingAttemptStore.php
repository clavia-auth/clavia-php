<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit\Application;

use Clavia\Sdk\Application\AttemptStore;
use Clavia\Sdk\Application\InMemoryAttemptStore;
use Override;
use Psr\Clock\ClockInterface;

/** An in-memory attempt store that records every sealed attempt put in it, and its state. */
final class RecordingAttemptStore implements AttemptStore
{
    /** @var list<array{record: string, state: string}> */
    public array $puts = [];

    private readonly InMemoryAttemptStore $store;

    public function __construct(ClockInterface $clock)
    {
        $this->store = InMemoryAttemptStore::forDevelopment($clock);
    }

    #[Override]
    public function put(string $record, string $state, int $ttl): void
    {
        $this->puts[] = ['record' => $record, 'state' => $state];
        $this->store->put($record, $state, $ttl);
    }

    #[Override]
    public function take(string $state): ?string
    {
        return $this->store->take($state);
    }
}
