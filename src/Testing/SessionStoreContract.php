<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Testing;

use Clavia\Sdk\Application\SessionIndex;
use Clavia\Sdk\Application\SessionStore;
use LogicException;
use PHPUnit\Framework\TestCase;
use RuntimeException;

use function bin2hex;
use function random_bytes;

/**
 * What every {@see SessionStore} must do, as PHPUnit tests: extend it, give it the store to test, and say how time
 * passes for it. The SDK's own stores pass it; an application's own (a database, Memcached) runs the same tests.
 * The TTL tests let 2 seconds pass at most.
 *
 * Example:
 *
 * ```php
 * final class DatabaseSessionStoreTest extends SessionStoreContract
 * {
 *     protected function sessionStore(): SessionStore
 *     {
 *         return new DatabaseSessionStore($this->connection);
 *     }
 *
 *     protected function wait(int $seconds): void
 *     {
 *         sleep($seconds);
 *     }
 * }
 * ```
 */
abstract class SessionStoreContract extends TestCase
{
    /** The store under test; each test makes keys of its own. */
    abstract protected function sessionStore(): SessionStore;

    /** Lets \$seconds pass for the store: a clock moved, or a real wait. */
    abstract protected function wait(int $seconds): void;

    public function testItReadsWhatItWasGivenAndNothingForAKeyItNeverHad(): void
    {
        $store = $this->sessionStore();
        $key = self::unique('key');
        $store->create($key, 'record-1', 60, SessionIndex::of(null, self::unique('sub')));

        self::assertSame('record-1', $store->read($key));
        self::assertNull($store->read(self::unique('key')));
    }

    public function testASaveReplacesTheSession(): void
    {
        $store = $this->sessionStore();
        $key = self::unique('key');
        $store->create($key, 'record-1', 60, SessionIndex::of(null, self::unique('sub')));
        $store->save($key, 'record-2', 60);

        self::assertSame('record-2', $store->read($key));
    }

    public function testASaveBringsNoEndedSessionBack(): void
    {
        $store = $this->sessionStore();
        $key = self::unique('key');
        $store->create($key, 'record-1', 60, SessionIndex::of(null, self::unique('sub')));
        $store->destroy($key);
        $store->save($key, 'record-2', 60);

        self::assertNull($store->read($key));
    }

    public function testADestroyEndsTheSessionAndGivesItBackOnce(): void
    {
        $store = $this->sessionStore();
        $key = self::unique('key');
        $store->create($key, 'record-1', 60, SessionIndex::of(null, self::unique('sub')));

        self::assertSame('record-1', $store->destroy($key));
        self::assertNull($store->read($key));
        self::assertNull($store->destroy($key));
    }

    public function testItEndsEverySessionOfASidAndOnlyThose(): void
    {
        $store = $this->sessionStore();
        $sid = self::unique('sid');
        $sub = self::unique('sub');
        [$first, $second, $other, $none] = [
            self::unique('key'),
            self::unique('key'),
            self::unique('key'),
            self::unique('key'),
        ];
        $store->create($first, 'a', 60, SessionIndex::of($sid, $sub));
        $store->create($second, 'b', 60, SessionIndex::of($sid, self::unique('sub')));
        $store->create($other, 'c', 60, SessionIndex::of(self::unique('sid'), $sub));
        $store->create($none, 'd', 60, SessionIndex::of(null, $sub));

        self::assertSame(2, $store->destroyBySid($sid));
        self::assertNull($store->read($first));
        self::assertNull($store->read($second));
        self::assertSame('c', $store->read($other));
        self::assertSame('d', $store->read($none));
        self::assertSame(0, $store->destroyBySid($sid));
    }

    public function testItEndsEverySessionOfAPersonAndOnlyTheirs(): void
    {
        $store = $this->sessionStore();
        $sub = self::unique('sub');
        [$first, $second, $other] = [self::unique('key'), self::unique('key'), self::unique('key')];
        $store->create($first, 'a', 60, SessionIndex::of(self::unique('sid'), $sub));
        $store->create($second, 'b', 60, SessionIndex::of(null, $sub));
        $store->create($other, 'c', 60, SessionIndex::of(null, self::unique('sub')));

        self::assertSame(2, $store->destroyBySubject($sub));
        self::assertNull($store->read($first));
        self::assertNull($store->read($second));
        self::assertSame('c', $store->read($other));
    }

    public function testItCountsNoSessionAlreadyEndedByItsIndex(): void
    {
        $store = $this->sessionStore();
        $sid = self::unique('sid');
        $sub = self::unique('sub');
        $key = self::unique('key');
        $store->create($key, 'a', 60, SessionIndex::of($sid, $sub));
        $store->destroy($key);

        self::assertSame(0, $store->destroyBySid($sid));
        self::assertSame(0, $store->destroyBySubject($sub));
    }

    public function testItForgetsASessionPastItsTtlAndASaveSetsANewOne(): void
    {
        $store = $this->sessionStore();
        [$kept, $gone] = [self::unique('key'), self::unique('key')];
        $store->create($kept, 'a', 1, SessionIndex::of(null, self::unique('sub')));
        $store->create($gone, 'b', 1, SessionIndex::of(null, self::unique('sub')));
        $store->save($kept, 'a2', 60);

        $this->wait(2);

        self::assertNull($store->read($gone));
        self::assertSame('a2', $store->read($kept));
    }

    public function testExclusivelyGivesBackWhatTheWorkReturns(): void
    {
        $store = $this->sessionStore();
        $key = self::unique('key');

        self::assertSame('done', $store->exclusively($key, static fn (): string => 'done'));
        self::assertSame(2, $store->exclusively($key, static fn (): int => 2));
    }

    public function testExclusivelyReleasesTheLockWhenTheWorkThrows(): void
    {
        $store = $this->sessionStore();
        $key = self::unique('key');
        $failure = new RuntimeException('The work failed.');

        try {
            $store->exclusively($key, static function () use ($failure): never {
                throw $failure;
            });
            self::fail('exclusively() swallowed what the work threw.');
        } catch (RuntimeException $thrown) {
            self::assertSame($failure, $thrown);
        }
        self::assertSame('after', $store->exclusively($key, static fn (): string => 'after'));
    }

    public function testANestedLockOnTheSameKeyIsRefusedNotAwaited(): void
    {
        $store = $this->sessionStore();
        $key = self::unique('key');
        $other = self::unique('key');

        $refused = $store->exclusively($key, static function () use ($store, $key): bool {
            try {
                $store->exclusively($key, static fn (): bool => true);
            } catch (LogicException) {
                return true;
            }

            return false;
        });

        self::assertTrue($refused, 'a nested exclusively() on the same key was not refused');
        self::assertSame('other', $store->exclusively($key, static fn (): string => $store->exclusively(
            $other,
            static fn (): string => 'other',
        )));
        self::assertSame('again', $store->exclusively($key, static fn (): string => 'again'));
    }

    /** @return non-empty-string */
    private static function unique(string $name): string
    {
        return 'contract:' . $name . ':' . bin2hex(random_bytes(12));
    }
}
