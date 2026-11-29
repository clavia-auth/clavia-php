<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Application;

/**
 * Where sign-in attempts wait for their callback: sealed records by their `state`, each taken once (clavia's
 * `docs/design/sdks.md` §2 _Sign-in attempt_, §4 _Ports_). `Redis\RedisAttemptStore` is the production one;
 * {@see InMemoryAttemptStore} is for development; an application's own passes
 * {@see \Clavia\Sdk\Testing\AttemptStoreContract}.
 *
 * Example:
 *
 * ```php
 * $attempts->put($sealed, $state, 600);
 * $sealed = $attempts->take($state);   // null the second time
 * ```
 */
interface AttemptStore
{
    /** Keeps an attempt under its \$state for \$ttl seconds. */
    public function put(string $record, string $state, int $ttl): void;

    /** The attempt under \$state, removed as it is read: of callers racing for it, one alone gets it. */
    public function take(string $state): ?string;
}
