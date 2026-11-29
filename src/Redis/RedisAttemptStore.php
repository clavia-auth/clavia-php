<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Redis;

use Clavia\Sdk\Application\AttemptStore;
use InvalidArgumentException;
use Override;
use Redis;
use RedisException;

use function is_string;
use function max;

/**
 * An {@see AttemptStore} in Redis, through `ext-redis`: sign-in attempts under `{prefix}attempt:{state}`, each taken
 * once. A take reads and deletes in one script, so of two callbacks with one state, one alone gets the attempt.
 *
 * The client must use no serializer and no key prefix of its own. Redis that cannot be reached is a
 * `RuntimeException`.
 *
 * Example:
 *
 * ```php
 * $attempts = new RedisAttemptStore($redis);
 * ```
 */
final readonly class RedisAttemptStore implements AttemptStore
{
    public const string DEFAULT_PREFIX = 'clavia:';

    // KEYS: the attempt. Read and removed at once.
    private const string TAKE = <<<'LUA'
        local record = redis.call('GET', KEYS[1])
        redis.call('DEL', KEYS[1])
        return record
        LUA;

    /** @throws InvalidArgumentException when the prefix is empty, or the client serializes or prefixes keys */
    public function __construct(private Redis $redis, private string $prefix = self::DEFAULT_PREFIX)
    {
        if ($prefix === '') {
            throw new InvalidArgumentException('The prefix keeps the store\'s keys apart: it cannot be empty.');
        }
        Client::check($redis);
    }

    #[Override]
    public function put(string $record, string $state, int $ttl): void
    {
        try {
            $this->redis->set($this->prefix . 'attempt:' . $state, $record, ['EX' => max(1, $ttl)]);
        } catch (RedisException $cause) {
            throw Client::unreachable('attempt store', $cause);
        }
    }

    #[Override]
    public function take(string $state): ?string
    {
        try {
            /** @var mixed $record */
            $record = $this->redis->eval(self::TAKE, [$this->prefix . 'attempt:' . $state], 1);
        } catch (RedisException $cause) {
            throw Client::unreachable('attempt store', $cause);
        }

        return is_string($record) ? $record : null;
    }
}
