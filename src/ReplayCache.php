<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk;

use RuntimeException;

/**
 * Values seen once, for a time: a DPoP proof's `jti` is claimed here per key (RFC 9449 §11.1), and later a
 * back-channel logout token's, so the same one is never accepted twice (clavia's `docs/design/sdks.md` §4, _Ports_).
 *
 * Every process that accepts the same proofs must share it: {@see Redis\RedisReplayCache} in production, an
 * application's own (a database, Memcached) passing {@see Testing\ReplayCacheContract}. {@see InMemoryReplayCache}
 * is for development only.
 *
 * Example:
 *
 * ```php
 * $replays = new RedisReplayCache($redis);
 * $replays->claim('dpop:' . $jkt . ':' . $digest, 65);   // true the first time, false the next
 * ```
 */
interface ReplayCache
{
    /**
     * True the first time \$key is claimed, false while it is remembered: for \$ttl seconds. Of callers racing for
     * the same key, one alone gets true.
     *
     * @param non-empty-string $key
     * @param positive-int $ttl
     * @throws RuntimeException when the cache cannot answer: the caller then refuses, it never lets the value through
     */
    public function claim(string $key, int $ttl): bool;
}
