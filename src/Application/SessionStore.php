<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Application;

use LogicException;
use RuntimeException;

/**
 * Where sessions are kept: sealed records, by the digest of their {@see Handle}, indexed by `sid` and `sub` for
 * back-channel logout, with a lock per session that serialises refreshes across processes (clavia's
 * `docs/design/sdks.md` §4, _Ports_). A store sees sealed records and digests only: a leaked one opens no session
 * and names nobody but by `sub` and `sid`.
 *
 * TTLs are in seconds; a record past its TTL is gone. `Redis\RedisSessionStore` is the production one;
 * {@see InMemorySessionStore} is for development; an application's own passes
 * {@see \Clavia\Sdk\Testing\SessionStoreContract}.
 *
 * Example:
 *
 * ```php
 * $store->create($handle->digest(), $sealed, $ttl, SessionIndex::of($sid, $sub));
 * $token = $store->exclusively($handle->digest(), fn (): string => $refreshIfStillDue());
 * ```
 */
interface SessionStore
{
    /** Keeps a new session under \$key, indexed. */
    public function create(string $key, string $record, int $ttl, SessionIndex $index): void;

    /** The session under \$key, or null: never kept, ended, or past its TTL. */
    public function read(string $key): ?string;

    /**
     * Replaces the session under \$key and its TTL, keeping its index. A session that no longer exists stays gone: a
     * refresh that finishes after a sign-out or a back-channel logout does not bring it back.
     */
    public function save(string $key, string $record, int $ttl): void;

    /** Ends the session under \$key, and gives it back; null when there was none. */
    public function destroy(string $key): ?string;

    /** Ends every session of an issuer's session \$sid; how many. */
    public function destroyBySid(string $sid): int;

    /** Ends every session of a person; how many. */
    public function destroyBySubject(string $sub): int;

    /**
     * Runs \$work while no other caller, in any process, holds the lock of \$key, and gives back what it returns.
     * The lock is released when \$work returns or throws.
     *
     * @template T
     * @param callable(): T $work
     * @return T
     * @throws LogicException when this process already holds the lock of \$key: a nested call would wait on itself
     * @throws RuntimeException when the store cannot answer
     */
    public function exclusively(string $key, callable $work): mixed;
}
