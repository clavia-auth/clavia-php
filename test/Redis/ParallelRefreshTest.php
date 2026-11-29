<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Redis;

use Clavia\Sdk\Application\Handle;
use Clavia\Sdk\Application\Person;
use Clavia\Sdk\Application\Session;
use Clavia\Sdk\Application\SessionIndex;
use Clavia\Sdk\Application\SessionKeys;
use Clavia\Sdk\Application\TokenSet;
use Clavia\Sdk\Internal\Sealing;
use Clavia\Sdk\Redis\RedisSessionStore;
use PHPUnit\Framework\TestCase;

use function array_map;
use function array_unique;
use function bin2hex;
use function random_bytes;
use function range;
use function time;
use function var_export;

/**
 * clavia's `docs/design/sdks.md` §7, _A refresh token is presented at most once_: twenty requests in twenty PHP
 * processes ask for the access token of one session at the same moment, it due, against a token endpoint that spends
 * a refresh token on its use. One refresh reaches the issuer, every request takes its token, and the session
 * survives.
 */
final class ParallelRefreshTest extends TestCase
{
    private const int PROCESSES = 20;

    public function testTwentyProcessesMakeOneRefreshAndEveryOneTakesTheNewToken(): void
    {
        $prefix = 'clavia-test:' . bin2hex(random_bytes(4)) . ':';
        $redis = Connection::redis();
        $sessionKey = SessionKeys::generate();
        $keys = SessionKeys::fromKeys([$sessionKey]);
        $handle = Handle::new();
        $key = $handle->digest();
        $now = time();
        // An access token that expires in 30 seconds: within the minute, so due.
        $session = Session::start(
            Person::fromClaims(['sub' => 'usr_fake']),
            'sid_fake',
            TokenSet::issued('at_old', $now + 30, RefreshingProvider::FIRST_REFRESH_TOKEN, 'id.token.old', ['openid']),
            $now,
            3_600,
        );
        $store = new RedisSessionStore($redis, $prefix);
        $store->create(
            $key,
            Sealing::sealSession($keys, $key, $session),
            3_600,
            SessionIndex::of('sid_fake', 'usr_fake'),
        );

        $code = 'echo Clavia\Sdk\Test\Redis\RefreshingProvider::accessToken($redis, '
            . var_export($prefix, true) . ', '
            . var_export($sessionKey, true) . ', '
            . var_export('__Host-clavia_session=' . $handle->value, true) . ', '
            . self::PROCESSES . ');';
        $processes = array_map(static fn (int $i): array => Connection::start($code), range(1, self::PROCESSES));
        $tokens = array_map(static fn (array $process): string => Connection::finish($process), $processes);

        self::assertSame('1', $redis->get($prefix . 'refreshes'), 'one refresh request reached the token endpoint');
        self::assertCount(1, array_unique($tokens), 'every process took the same token');
        self::assertMatchesRegularExpression('/^at_[0-9a-f]{32}$/D', $tokens[0]);
        $sealed = $store->read($key);
        self::assertNotNull($sealed, 'the session survived');
        $after = Sealing::openSession($keys, $key, $sealed);
        self::assertSame($tokens[0], $after?->tokens->accessToken);
        self::assertNotSame(RefreshingProvider::FIRST_REFRESH_TOKEN, $after?->tokens->refreshToken);
    }
}
