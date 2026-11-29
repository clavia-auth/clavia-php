<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Redis;

use Clavia\Sdk\Redis\RedisReplayCache;
use Clavia\Sdk\ReplayCache;
use Clavia\Sdk\Testing\ReplayCacheContract;
use InvalidArgumentException;
use Override;
use Redis;
use RuntimeException;

use function bin2hex;
use function explode;
use function getenv;
use function is_string;
use function random_bytes;
use function sleep;

/**
 * The contract against a real Redis, at `CLAVIA_TEST_REDIS` (`host:port`): the `Redis` suite, which CI runs with a
 * Redis service (`composer test-redis`).
 */
final class RedisReplayCacheTest extends ReplayCacheContract
{
    #[Override]
    protected function replayCache(): ReplayCache
    {
        return new RedisReplayCache(self::redis());
    }

    #[Override]
    protected function wait(int $seconds): void
    {
        sleep($seconds);
    }

    public function testAPrefixKeepsTheKeysApart(): void
    {
        $redis = self::redis();
        $one = new RedisReplayCache($redis, 'clavia:test-one:');
        $two = new RedisReplayCache($redis, 'clavia:test-two:');
        $key = 'prefix:' . bin2hex(random_bytes(8));

        self::assertTrue($one->claim($key, 60));
        self::assertTrue($two->claim($key, 60));
        self::assertSame(60, $redis->ttl('clavia:test-one:' . $key));
    }

    public function testAnEmptyPrefixIsRefused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new RedisReplayCache(self::redis(), '');
    }

    public function testRedisThatCannotBeReachedIsAFailureNotAClaim(): void
    {
        // A client whose Redis is not there (it connects on its first command): ext-redis throws, and the cache
        // says it cannot answer rather than that the value was seen.
        $redis = new Redis(['host' => '127.0.0.1', 'port' => 1, 'connectTimeout' => 0.5]);

        try {
            (new RedisReplayCache($redis))->claim('unreachable:' . bin2hex(random_bytes(8)), 60);
            self::fail('A Redis that is not there claimed a value.');
        } catch (RuntimeException $error) {
            self::assertSame('The replay cache could not be reached.', $error->getMessage());
        }
    }

    public function testAClientInATransactionIsAFailureNotAClaim(): void
    {
        $redis = self::redis();
        $redis->multi();

        try {
            $this->expectException(RuntimeException::class);
            (new RedisReplayCache($redis))->claim('multi:' . bin2hex(random_bytes(8)), 60);
        } finally {
            $redis->discard();
        }
    }

    private static function redis(): Redis
    {
        $address = getenv('CLAVIA_TEST_REDIS');
        if (!is_string($address) || $address === '') {
            self::fail('CLAVIA_TEST_REDIS names the Redis to test against (host:port).');
        }
        [$host, $port] = explode(':', $address, 2) + [1 => '6379'];
        $redis = new Redis();
        $redis->connect($host, (int) $port, 2.0);

        return $redis;
    }
}
