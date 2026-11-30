<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Example;

use DateInterval;
use DateTimeImmutable;
use Override;
use Psr\SimpleCache\CacheInterface;
use Redis;

use function is_string;
use function json_decode;
use function json_encode;
use function preg_match;

use const JSON_THROW_ON_ERROR;

/**
 * A PSR-16 cache in the Redis every process of the example shares, so the issuer's discovery document and keys
 * read by one request are held for the next. PHP's built-in server runs `index.php` afresh for each request: with
 * the SDK's default in-memory cache, a back-channel logout would fetch the keys again while the issuer that posted it
 * waits for the answer (clavia-auth/clavia-php#52).
 *
 * Values are JSON, which is all the SDK caches (arrays of scalars). Keys are prefixed, and held to PSR-16's
 * alphabet. An application already holding a PSR-16 cache (Symfony's, Laminas') passes that one instead.
 */
final readonly class RedisCache implements CacheInterface
{
    public function __construct(private Redis $redis, private string $prefix = 'clavia-example:cache:')
    {
    }

    #[Override]
    public function get(string $key, mixed $default = null): mixed
    {
        /** @var mixed $value */
        $value = $this->redis->get($this->key($key));

        return is_string($value) ? json_decode($value, true, 64, JSON_THROW_ON_ERROR) : $default;
    }

    #[Override]
    public function set(string $key, mixed $value, null|int|DateInterval $ttl = null): bool
    {
        $seconds = $ttl instanceof DateInterval
            ? (new DateTimeImmutable('@0'))->add($ttl)->getTimestamp()
            : $ttl;
        if ($seconds !== null && $seconds <= 0) {
            return $this->delete($key);
        }
        $json = json_encode($value, JSON_THROW_ON_ERROR);

        return $seconds === null
            ? $this->redis->set($this->key($key), $json) === true
            : $this->redis->set($this->key($key), $json, ['EX' => $seconds]) === true;
    }

    #[Override]
    public function delete(string $key): bool
    {
        $this->redis->del($this->key($key));

        return true;
    }

    /** Nothing else of the database is touched: clearing is not offered, and says so. */
    #[Override]
    public function clear(): bool
    {
        return false;
    }

    /** @return array<string, mixed> */
    #[Override]
    public function getMultiple(iterable $keys, mixed $default = null): array
    {
        $values = [];
        /** @var mixed $key */
        foreach ($keys as $key) {
            $key = self::name($key);
            /** @var mixed */
            $values[$key] = $this->get($key, $default);
        }

        return $values;
    }

    #[Override]
    public function setMultiple(iterable $values, null|int|DateInterval $ttl = null): bool
    {
        $done = true;
        /**
         * @var mixed $key
         * @var mixed $value
         */
        foreach ($values as $key => $value) {
            $done = $this->set(self::name($key), $value, $ttl) && $done;
        }

        return $done;
    }

    #[Override]
    public function deleteMultiple(iterable $keys): bool
    {
        /** @var mixed $key */
        foreach ($keys as $key) {
            $this->delete(self::name($key));
        }

        return true;
    }

    #[Override]
    public function has(string $key): bool
    {
        return $this->redis->exists($this->key($key)) > 0;
    }

    /** A key of the `*Multiple` methods, which PSR-16 types as `iterable` alone: a string, or refused. */
    private static function name(mixed $key): string
    {
        return is_string($key) ? $key : throw new InvalidCacheKey();
    }

    /**
     * The key in Redis, once it is one PSR-16 allows: not empty, and none of its reserved characters. Longer than
     * PSR-16's 64 is taken, as most implementations do: the SDK's keys name the issuer by its SHA-256.
     */
    private function key(string $key): string
    {
        // PSR-16 §1.2: {}()/\@: are reserved. The class holds a backslash, escaped once for PHP and once for PCRE.
        if ($key === '' || preg_match('#[{}()/\\\\@:]#', $key) === 1) {
            throw new InvalidCacheKey();
        }

        return $this->prefix . $key;
    }
}
