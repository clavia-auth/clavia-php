<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Redis;

use Clavia\Sdk\Application\SessionIndex;
use Clavia\Sdk\Application\SessionStore;
use Clavia\Sdk\Internal\Base64Url;
use InvalidArgumentException;
use LogicException;
use Override;
use Redis;
use RedisException;
use RuntimeException;

use function count;
use function hash;
use function hrtime;
use function is_int;
use function is_string;
use function max;
use function min;
use function random_bytes;
use function sprintf;
use function usleep;

/**
 * A {@see SessionStore} in Redis, through `ext-redis`, shared by every process of the application: the store to run
 * in production (clavia's `docs/design/sdks.md` §2 _Refresh_, §4 _Ports_), as `@clavia-auth/core`'s is.
 *
 * - A session is kept under `{prefix}session:{digest}`, sealed, with two indexes, by `sid` and by `sub` (each by its
 *   SHA-256), so that back-channel logout ends them. An index lives as long as its longest session.
 * - Every write that touches more than one key is a Lua script, so it is atomic. That needs a standalone Redis (or
 *   Sentinel) **7.0 or later**, not a Cluster.
 * - {@see RedisSessionStore::exclusively()} takes `{prefix}lock:{digest}` with `SET NX PX` and a random token, for a
 *   10-second lease. It waits while another process holds it, for up to 15 seconds, longer than a lease, so a lock
 *   left by a process that died is waited out rather than reported. It is released by a script that checks the token:
 *   a lease that ran out may be somebody else's by then.
 *
 * The client must use no serializer and no key prefix of its own (`Redis::OPT_SERIALIZER`, `Redis::OPT_PREFIX`): the
 * scripts read and name the keys as they are. Redis that cannot be reached is a {@see RuntimeException}.
 *
 * Example:
 *
 * ```php
 * $redis = new Redis();
 * $redis->connect('redis.internal', 6379);
 * $sessions = new RedisSessionStore($redis);
 * ```
 */
final class RedisSessionStore implements SessionStore
{
    public const string DEFAULT_PREFIX = 'clavia:';
    public const int DEFAULT_LEASE_MS = 10_000;
    public const int DEFAULT_WAIT_MS = 15_000;

    // KEYS: the session, the set of its index keys, then each index. ARGV: the record, the TTL, the session's key.
    // An index lives as long as its longest session: EXPIRE NX sets a first TTL, GT only ever extends it.
    private const string CREATE = <<<'LUA'
        redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[2])
        redis.call('DEL', KEYS[2])
        for i = 3, #KEYS do
          redis.call('SADD', KEYS[i], ARGV[3])
          redis.call('EXPIRE', KEYS[i], ARGV[2], 'NX')
          redis.call('EXPIRE', KEYS[i], ARGV[2], 'GT')
          redis.call('SADD', KEYS[2], KEYS[i])
        end
        redis.call('EXPIRE', KEYS[2], ARGV[2])
        return 1
        LUA;

    // KEYS: the session, the set of its index keys. ARGV: the record, the TTL. Nothing when the session is gone
    // (XX): a refresh that ends after a sign-out does not bring the session back.
    private const string SAVE = <<<'LUA'
        if not redis.call('SET', KEYS[1], ARGV[1], 'XX', 'EX', ARGV[2]) then
          return 0
        end
        redis.call('EXPIRE', KEYS[2], ARGV[2])
        for _, index in ipairs(redis.call('SMEMBERS', KEYS[2])) do
          redis.call('EXPIRE', index, ARGV[2], 'NX')
          redis.call('EXPIRE', index, ARGV[2], 'GT')
        end
        return 1
        LUA;

    // KEYS: the session, the set of its index keys. ARGV: the session's key. Returns the record, or nil.
    private const string DESTROY = <<<'LUA'
        local record = redis.call('GET', KEYS[1])
        redis.call('DEL', KEYS[1])
        for _, index in ipairs(redis.call('SMEMBERS', KEYS[2])) do
          redis.call('SREM', index, ARGV[1])
        end
        redis.call('DEL', KEYS[2])
        return record
        LUA;

    // KEYS: an index. ARGV: the prefix. Ends every session the index names, counting only those still there.
    private const string DESTROY_INDEXED = <<<'LUA'
        local count = 0
        for _, key in ipairs(redis.call('SMEMBERS', KEYS[1])) do
          local indexes = ARGV[1] .. 'indexes:' .. key
          count = count + redis.call('DEL', ARGV[1] .. 'session:' .. key)
          for _, index in ipairs(redis.call('SMEMBERS', indexes)) do
            redis.call('SREM', index, key)
          end
          redis.call('DEL', indexes)
        end
        redis.call('DEL', KEYS[1])
        return count
        LUA;

    // KEYS: the lock. ARGV: the holder's token. Released only by its holder.
    private const string RELEASE = <<<'LUA'
        if redis.call('GET', KEYS[1]) == ARGV[1] then
          return redis.call('DEL', KEYS[1])
        end
        return 0
        LUA;

    /** @var array<string, true> the locks this process holds, whatever store instance took them */
    private static array $held = [];

    /**
     * @param int $leaseMs how long a session's lock is held at most, far longer than a refresh
     * @param int $waitMs how long a caller waits for another's lock before giving up
     * @throws InvalidArgumentException when the prefix is empty, a duration is not positive, or the client
     *         serializes or prefixes keys
     */
    public function __construct(
        private readonly Redis $redis,
        private readonly string $prefix = self::DEFAULT_PREFIX,
        private readonly int $leaseMs = self::DEFAULT_LEASE_MS,
        private readonly int $waitMs = self::DEFAULT_WAIT_MS,
    ) {
        if ($prefix === '') {
            throw new InvalidArgumentException('The prefix keeps the store\'s keys apart: it cannot be empty.');
        }
        if ($leaseMs <= 0 || $waitMs <= 0) {
            throw new InvalidArgumentException('The lock\'s lease and wait are positive numbers of milliseconds.');
        }
        Client::check($redis);
    }

    #[Override]
    public function create(string $key, string $record, int $ttl, SessionIndex $index): void
    {
        $keys = [$this->session($key), $this->indexes($key), $this->index('sub', $index->sub)];
        if ($index->sid !== null) {
            $keys[] = $this->index('sid', $index->sid);
        }
        $this->eval(self::CREATE, $keys, [$record, self::seconds($ttl), $key]);
    }

    #[Override]
    public function read(string $key): ?string
    {
        try {
            $record = $this->redis->get($this->session($key));
        } catch (RedisException $cause) {
            throw Client::unreachable('session store', $cause);
        }

        return is_string($record) ? $record : null;
    }

    #[Override]
    public function save(string $key, string $record, int $ttl): void
    {
        $this->eval(self::SAVE, [$this->session($key), $this->indexes($key)], [$record, self::seconds($ttl)]);
    }

    #[Override]
    public function destroy(string $key): ?string
    {
        /** @var mixed $record */
        $record = $this->eval(self::DESTROY, [$this->session($key), $this->indexes($key)], [$key]);

        return is_string($record) ? $record : null;
    }

    #[Override]
    public function destroyBySid(string $sid): int
    {
        /** @var mixed $count */
        $count = $this->eval(self::DESTROY_INDEXED, [$this->index('sid', $sid)], [$this->prefix]);

        return is_int($count) ? $count : 0;
    }

    #[Override]
    public function destroyBySubject(string $sub): int
    {
        /** @var mixed $count */
        $count = $this->eval(self::DESTROY_INDEXED, [$this->index('sub', $sub)], [$this->prefix]);

        return is_int($count) ? $count : 0;
    }

    #[Override]
    public function exclusively(string $key, callable $work): mixed
    {
        $lock = $this->prefix . 'lock:' . $key;
        if (isset(self::$held[$lock])) {
            throw new LogicException(sprintf('This process already holds the lock of session %s.', $key));
        }
        $token = Base64Url::encode(random_bytes(16));
        $deadline = hrtime(true) + $this->waitMs * 1_000_000;
        $pause = 10;
        while (!$this->acquire($lock, $token)) {
            if (hrtime(true) >= $deadline) {
                throw new RuntimeException(sprintf(
                    'The lock of a session was held by another caller for %d ms; nothing was done.',
                    $this->waitMs,
                ));
            }
            usleep($pause * 1000);
            $pause = min($pause * 2, 200);
        }
        self::$held[$lock] = true;
        try {
            return $work();
        } finally {
            unset(self::$held[$lock]);
            try {
                $this->redis->eval(self::RELEASE, [$lock, $token], 1);
            } catch (RedisException) {
                // The lease frees it: a release that fails must not hide what the work did or threw.
            }
        }
    }

    private function acquire(string $lock, string $token): bool
    {
        try {
            /** @var mixed $set the stub says bool; in MULTI or pipeline mode, ext-redis answers with the client */
            $set = $this->redis->set($lock, $token, ['NX', 'PX' => $this->leaseMs]);
        } catch (RedisException $cause) {
            throw Client::unreachable('session store', $cause);
        }
        if ($set instanceof Redis) {
            throw new RuntimeException('The session store\'s Redis client is in a transaction or a pipeline.');
        }

        return $set === true;
    }

    /**
     * @param list<string> $keys
     * @param list<string|int> $arguments
     */
    private function eval(string $script, array $keys, array $arguments): mixed
    {
        try {
            return $this->redis->eval($script, [...$keys, ...$arguments], count($keys));
        } catch (RedisException $cause) {
            throw Client::unreachable('session store', $cause);
        }
    }

    private function session(string $key): string
    {
        return $this->prefix . 'session:' . $key;
    }

    private function indexes(string $key): string
    {
        return $this->prefix . 'indexes:' . $key;
    }

    /** @param 'sid'|'sub' $kind */
    private function index(string $kind, string $value): string
    {
        return $this->prefix . $kind . ':' . Base64Url::encode(hash('sha256', $value, true));
    }

    /** A TTL Redis takes: whole seconds, at least one. */
    private static function seconds(int $ttl): int
    {
        return max(1, $ttl);
    }
}
