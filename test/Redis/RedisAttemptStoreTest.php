<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Redis;

use Clavia\Sdk\Application\AttemptStore;
use Clavia\Sdk\Redis\RedisAttemptStore;
use Clavia\Sdk\Testing\AttemptStoreContract;
use Override;

use function array_filter;
use function array_map;
use function array_values;
use function bin2hex;
use function random_bytes;
use function sleep;
use function var_export;

/** The attempt store's contract against a real Redis, and five processes racing for one attempt. */
final class RedisAttemptStoreTest extends AttemptStoreContract
{
    #[Override]
    protected function attemptStore(): AttemptStore
    {
        return new RedisAttemptStore(Connection::redis(), 'clavia-test:' . bin2hex(random_bytes(4)) . ':');
    }

    #[Override]
    protected function wait(int $seconds): void
    {
        sleep($seconds);
    }

    public function testOfFiveProcessesRacingForAnAttemptOneAloneGetsIt(): void
    {
        $prefix = 'clavia-test:' . bin2hex(random_bytes(4)) . ':';
        (new RedisAttemptStore(Connection::redis(), $prefix))->put('the-attempt', 'state-1', 60);
        $code = '$store = new Clavia\Sdk\Redis\RedisAttemptStore($redis, ' . var_export($prefix, true) . ');'
            . 'echo $store->take("state-1") ?? "";';

        $processes = array_map(static fn (int $i): array => Connection::start($code), [1, 2, 3, 4, 5]);
        $taken = array_map(static fn (array $process): string => Connection::finish($process), $processes);

        self::assertSame(['the-attempt'], array_values(array_filter($taken, static fn (string $t): bool => $t !== '')));
    }
}
