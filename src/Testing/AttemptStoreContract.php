<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Testing;

use Clavia\Sdk\Application\AttemptStore;
use PHPUnit\Framework\TestCase;

use function bin2hex;
use function random_bytes;

/**
 * What every {@see AttemptStore} must do, as PHPUnit tests: extend it, give it the store to test, and say how time
 * passes for it. The TTL test lets 2 seconds pass. That one of two processes racing for an attempt alone gets it
 * is for a store shared between processes to show in its own tests.
 *
 * Example:
 *
 * ```php
 * final class DatabaseAttemptStoreTest extends AttemptStoreContract
 * {
 *     protected function attemptStore(): AttemptStore
 *     {
 *         return new DatabaseAttemptStore($this->connection);
 *     }
 *
 *     protected function wait(int $seconds): void
 *     {
 *         sleep($seconds);
 *     }
 * }
 * ```
 */
abstract class AttemptStoreContract extends TestCase
{
    /** The store under test; each test makes states of its own. */
    abstract protected function attemptStore(): AttemptStore;

    /** Lets \$seconds pass for the store: a clock moved, or a real wait. */
    abstract protected function wait(int $seconds): void;

    public function testItGivesAnAttemptBackOnce(): void
    {
        $store = $this->attemptStore();
        $state = self::unique();
        $store->put('attempt', $state, 60);

        self::assertSame('attempt', $store->take($state));
        self::assertNull($store->take($state));
    }

    public function testItGivesNothingForAStateItNeverHad(): void
    {
        self::assertNull($this->attemptStore()->take(self::unique()));
    }

    public function testItKeepsAttemptsApart(): void
    {
        $store = $this->attemptStore();
        [$one, $two] = [self::unique(), self::unique()];
        $store->put('one', $one, 60);
        $store->put('two', $two, 60);

        self::assertSame('two', $store->take($two));
        self::assertSame('one', $store->take($one));
    }

    public function testItForgetsAnAttemptPastItsTtl(): void
    {
        $store = $this->attemptStore();
        $state = self::unique();
        $store->put('attempt', $state, 1);

        $this->wait(2);

        self::assertNull($store->take($state));
    }

    /** @return non-empty-string */
    private static function unique(): string
    {
        return 'contract:state:' . bin2hex(random_bytes(12));
    }
}
