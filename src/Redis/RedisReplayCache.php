<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Redis;

use Clavia\Sdk\ReplayCache;
use InvalidArgumentException;
use Override;
use Redis;
use RedisException;
use RuntimeException;

/**
 * A {@see ReplayCache} in Redis, through `ext-redis` (clavia's `docs/design/sdks.md` §4, _Ports_): a claim is one
 * `SET key 1 NX EX ttl`, so of processes racing for the same value, Redis lets one alone through. Keys are prefixed
 * (`clavia:replay:` by default), so the cache can share a database with others.
 *
 * Redis that cannot be reached is a {@see RuntimeException}: the caller refuses, it never lets the value through.
 *
 * Example:
 *
 * ```php
 * $redis = new Redis();
 * $redis->connect('redis.internal', 6379);
 * $replays = new RedisReplayCache($redis);
 * ```
 */
final readonly class RedisReplayCache implements ReplayCache
{
    public const string DEFAULT_PREFIX = 'clavia:replay:';

    /** @throws InvalidArgumentException when the prefix is empty */
    public function __construct(private Redis $redis, private string $prefix = self::DEFAULT_PREFIX)
    {
        if ($prefix === '') {
            throw new InvalidArgumentException('The prefix keeps the cache\'s keys apart: it cannot be empty.');
        }
    }

    #[Override]
    public function claim(string $key, int $ttl): bool
    {
        try {
            /** @var mixed $set the stub says bool; in MULTI or pipeline mode, ext-redis answers with the client */
            $set = $this->redis->set($this->prefix . $key, '1', ['NX', 'EX' => $ttl]);
        } catch (RedisException $cause) {
            throw new RuntimeException('The replay cache could not be reached.', 0, $cause);
        }
        if ($set instanceof Redis) {
            // A client left in MULTI or pipeline mode answers with itself: nothing was claimed.
            throw new RuntimeException('The replay cache\'s Redis client is in a transaction or a pipeline.');
        }
        if ($set !== true && !$this->redis->isConnected()) {
            // A closed client answers false without a word: that is no answer, not a value already seen.
            throw new RuntimeException('The replay cache could not be reached.');
        }

        return $set === true;
    }
}
