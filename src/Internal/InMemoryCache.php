<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Internal;

use DateInterval;
use Override;
use Psr\Clock\ClockInterface;
use Psr\SimpleCache\CacheInterface;

use function array_key_exists;
use function is_int;
use function is_string;

/**
 * The cache used when none is given: this process's memory, for as long as the object lives. It is what the SDK
 * needs of PSR-16, keyed by the SDK's own keys, not a general purpose cache.
 *
 * @internal
 * @psalm-internal Clavia\Sdk
 */
final class InMemoryCache implements CacheInterface
{
    /** @var array<string, array{mixed, int|null}> the value, and when it expires (a timestamp) or null */
    private array $entries = [];

    public function __construct(private readonly ClockInterface $clock)
    {
    }

    #[Override]
    public function get(string $key, mixed $default = null): mixed
    {
        if (!$this->has($key)) {
            return $default;
        }

        return $this->entries[$key][0];
    }

    #[Override]
    public function set(string $key, mixed $value, null|int|DateInterval $ttl = null): bool
    {
        $now = $this->clock->now();
        $until = match (true) {
            $ttl === null => null,
            $ttl instanceof DateInterval => $now->add($ttl)->getTimestamp(),
            default => $now->getTimestamp() + $ttl,
        };
        if ($until !== null && $until <= $now->getTimestamp()) {
            unset($this->entries[$key]);

            return true;
        }
        $this->entries[$key] = [$value, $until];

        return true;
    }

    #[Override]
    public function delete(string $key): bool
    {
        unset($this->entries[$key]);

        return true;
    }

    #[Override]
    public function clear(): bool
    {
        $this->entries = [];

        return true;
    }

    /**
     * @param iterable<string> $keys
     * @return iterable<string, mixed>
     */
    #[Override]
    public function getMultiple(iterable $keys, mixed $default = null): iterable
    {
        $values = [];
        foreach ($keys as $key) {
            /** @var mixed */
            $values[$key] = $this->get($key, $default);
        }

        return $values;
    }

    /** @param iterable<mixed, mixed> $values */
    #[Override]
    public function setMultiple(iterable $values, null|int|DateInterval $ttl = null): bool
    {
        /**
         * @var mixed $key
         * @var mixed $value
         */
        foreach ($values as $key => $value) {
            if (is_string($key) || is_int($key)) {
                $this->set((string) $key, $value, $ttl);
            }
        }

        return true;
    }

    /** @param iterable<string> $keys */
    #[Override]
    public function deleteMultiple(iterable $keys): bool
    {
        foreach ($keys as $key) {
            unset($this->entries[$key]);
        }

        return true;
    }

    #[Override]
    public function has(string $key): bool
    {
        if (!array_key_exists($key, $this->entries)) {
            return false;
        }
        $until = $this->entries[$key][1];
        if ($until !== null && $until <= $this->clock->now()->getTimestamp()) {
            unset($this->entries[$key]);

            return false;
        }

        return true;
    }
}
