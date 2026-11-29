<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Testing;

use Clavia\Sdk\ReplayCache;
use PHPUnit\Framework\TestCase;

use function bin2hex;
use function random_bytes;

/**
 * What every {@see ReplayCache} must do, as PHPUnit tests: extend it, give it the cache to test, and say how time
 * passes for it. The SDK's own caches pass it; an application's own (a database, Memcached) runs the same tests.
 *
 * Example:
 *
 * ```php
 * final class DatabaseReplayCacheTest extends ReplayCacheContract
 * {
 *     protected function replayCache(): ReplayCache
 *     {
 *         return new DatabaseReplayCache($this->connection);
 *     }
 *
 *     protected function wait(int $seconds): void
 *     {
 *         sleep($seconds);
 *     }
 * }
 * ```
 */
abstract class ReplayCacheContract extends TestCase
{
    /** The cache under test, empty of the keys the tests use (each test makes its own). */
    abstract protected function replayCache(): ReplayCache;

    /** Lets \$seconds pass for the cache: a clock moved, or a real wait. */
    abstract protected function wait(int $seconds): void;

    public function testAValueIsClaimedOnce(): void
    {
        $cache = $this->replayCache();
        $key = self::key();

        self::assertTrue($cache->claim($key, 60));
        self::assertFalse($cache->claim($key, 60));
        self::assertFalse($cache->claim($key, 60));
    }

    public function testValuesAreClaimedApart(): void
    {
        $cache = $this->replayCache();

        self::assertTrue($cache->claim(self::key(), 60));
        self::assertTrue($cache->claim(self::key(), 60));
    }

    public function testAValueIsRememberedForItsTtl(): void
    {
        $cache = $this->replayCache();
        $key = self::key();
        $cache->claim($key, 3);

        $this->wait(1);
        self::assertFalse($cache->claim($key, 3));
    }

    public function testAValueIsForgottenAfterItsTtl(): void
    {
        $cache = $this->replayCache();
        $key = self::key();
        $cache->claim($key, 1);

        $this->wait(2);
        self::assertTrue($cache->claim($key, 1));
    }

    public function testAClaimRefusedDoesNotExtendTheTtl(): void
    {
        $cache = $this->replayCache();
        $key = self::key();
        $cache->claim($key, 2);

        $this->wait(1);
        self::assertFalse($cache->claim($key, 60));
        $this->wait(2);
        self::assertTrue($cache->claim($key, 60));
    }

    /** @return non-empty-string */
    private static function key(): string
    {
        return 'contract:' . bin2hex(random_bytes(16));
    }
}
