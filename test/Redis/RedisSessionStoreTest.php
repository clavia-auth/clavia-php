<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Redis;

use Clavia\Sdk\Application\SessionIndex;
use Clavia\Sdk\Application\SessionStore;
use Clavia\Sdk\Redis\RedisSessionStore;
use Clavia\Sdk\Testing\SessionStoreContract;
use InvalidArgumentException;
use Override;
use Redis;
use RuntimeException;

use function array_map;
use function bin2hex;
use function hrtime;
use function random_bytes;
use function sleep;
use function usleep;
use function var_export;

/**
 * The session store's contract against a real Redis, and what only Redis and several processes can show: one
 * holder of a session's lock at a time across processes, a lock left by a process that died waited out, and a
 * release that never takes somebody else's lock.
 */
final class RedisSessionStoreTest extends SessionStoreContract
{
    #[Override]
    protected function sessionStore(): SessionStore
    {
        return new RedisSessionStore(Connection::redis(), 'clavia-test:' . bin2hex(random_bytes(4)) . ':');
    }

    #[Override]
    protected function wait(int $seconds): void
    {
        sleep($seconds);
    }

    public function testFourProcessesHoldALockOneAtATime(): void
    {
        // Each reads a counter, waits, and writes it back plus one: without the lock, they would overwrite each
        // other and the counter would end below four.
        $prefix = 'clavia-test:' . bin2hex(random_bytes(4)) . ':';
        $counter = $prefix . 'counter';
        $code = '$store = new Clavia\Sdk\Redis\RedisSessionStore($redis, ' . var_export($prefix, true) . ');'
            . '$store->exclusively("one-session", function () use ($redis) {'
            . '  $n = (int) $redis->get(' . var_export($counter, true) . '); usleep(150000);'
            . '  $redis->set(' . var_export($counter, true) . ', (string) ($n + 1)); });';
        $start = hrtime(true);

        $processes = array_map(static fn (int $i): array => Connection::start($code), [1, 2, 3, 4]);
        foreach ($processes as $process) {
            Connection::finish($process);
        }

        self::assertSame('4', Connection::redis()->get($counter));
        $took = (float) (hrtime(true) - $start) / 1e9;
        self::assertGreaterThanOrEqual(0.6, $took, 'four holders, 150 ms each, in turn');
    }

    public function testALockLeftByAProcessThatDiedIsWaitedOut(): void
    {
        // The process exits inside the work, so its finally never runs and the lock is never released.
        $prefix = 'clavia-test:' . bin2hex(random_bytes(4)) . ':';
        Connection::finish(Connection::start(
            '$store = new Clavia\Sdk\Redis\RedisSessionStore($redis, ' . var_export($prefix, true) . ', 1000);'
            . '$store->exclusively("one-session", function () { exit(0); });',
        ));
        $store = new RedisSessionStore(Connection::redis(), $prefix, 1000, 5000);
        $start = hrtime(true);

        self::assertSame('done', $store->exclusively('one-session', static fn (): string => 'done'));

        $waited = (float) (hrtime(true) - $start) / 1e9;
        self::assertGreaterThan(0.2, $waited, 'the dead process\'s lease was still running');
        self::assertLessThan(3.0, $waited, 'the lease ended within its second');
    }

    public function testALockHeldLongerThanTheWaitIsReportedAndLeftAlone(): void
    {
        $prefix = 'clavia-test:' . bin2hex(random_bytes(4)) . ':';
        $redis = Connection::redis();
        $redis->set($prefix . 'lock:one-session', 'someone-else', ['PX' => 5000]);
        $store = new RedisSessionStore($redis, $prefix, 1000, 300);
        $ran = false;

        try {
            $store->exclusively('one-session', static function () use (&$ran): void {
                $ran = true;
            });
            self::fail('exclusively() ran while another caller held the lock.');
        } catch (RuntimeException $refused) {
            self::assertStringContainsString('300 ms', $refused->getMessage());
        }

        self::assertFalse($ran);
        self::assertSame('someone-else', $redis->get($prefix . 'lock:one-session'));
    }

    public function testAReleaseNeverTakesSomebodyElsesLock(): void
    {
        // The work outlasts its lease; meanwhile another caller takes the lock. Releasing must leave it to them.
        $prefix = 'clavia-test:' . bin2hex(random_bytes(4)) . ':';
        $redis = Connection::redis();
        $lock = $prefix . 'lock:one-session';
        $store = new RedisSessionStore($redis, $prefix, 200);

        $store->exclusively('one-session', static function () use ($redis, $lock): void {
            usleep(400_000);
            $redis->set($lock, 'the-next-holder', ['PX' => 5000]);
        });

        self::assertSame('the-next-holder', $redis->get($lock));
    }

    public function testTheIndexesFollowTheSessionsTtl(): void
    {
        $prefix = 'clavia-test:' . bin2hex(random_bytes(4)) . ':';
        $redis = Connection::redis();
        $store = new RedisSessionStore($redis, $prefix);
        $store->create('short', 'a', 30, SessionIndex::of('sid-1', 'sub-1'));
        $store->create('long', 'b', 300, SessionIndex::of('sid-1', 'sub-1'));
        $store->save('short', 'a2', 60);

        $ttls = array_map(
            static fn (string $key): int => (int) $redis->ttl($key),
            $redis->keys($prefix . 's[iu][db]:*'),
        );

        self::assertCount(2, $ttls);
        foreach ($ttls as $ttl) {
            self::assertGreaterThan(290, $ttl, 'an index lives as long as its longest session');
        }
        self::assertLessThanOrEqual(60, $redis->ttl($prefix . 'session:short'));
        self::assertGreaterThan(50, $redis->ttl($prefix . 'session:short'));
    }

    public function testAClientThatSerializesOrPrefixesIsRefused(): void
    {
        $serializing = Connection::redis();
        $serializing->setOption(Redis::OPT_SERIALIZER, Redis::SERIALIZER_PHP);
        $prefixing = Connection::redis();
        $prefixing->setOption(Redis::OPT_PREFIX, 'app:');

        foreach (['a serializer' => $serializing, 'a prefix' => $prefixing] as $what => $redis) {
            try {
                new RedisSessionStore($redis);
                self::fail('A client with ' . $what . ' was accepted.');
            } catch (InvalidArgumentException $refused) {
                self::assertStringContainsString('Redis client must', $refused->getMessage(), $what);
            }
        }
    }

    public function testRedisThatCannotBeReachedIsAFailure(): void
    {
        $store = new RedisSessionStore(new Redis(['host' => '127.0.0.1', 'port' => 1, 'connectTimeout' => 0.5]));

        $calls = [
            'read' => static fn (): ?string => $store->read('k'),
            'lock' => static fn (): int => $store->exclusively('k', static fn (): int => 1),
        ];
        foreach ($calls as $what => $call) {
            try {
                $call();
                self::fail($what . ' answered without a Redis.');
            } catch (RuntimeException $error) {
                self::assertSame('The session store could not be reached.', $error->getMessage(), $what);
            }
        }
    }
}
