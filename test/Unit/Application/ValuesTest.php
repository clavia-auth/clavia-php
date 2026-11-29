<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit\Application;

use Clavia\Sdk\Application\Person;
use Clavia\Sdk\Application\ReturnTo;
use Clavia\Sdk\Application\Session;
use Clavia\Sdk\Application\SessionIndex;
use Clavia\Sdk\Application\SignInAttempt;
use Clavia\Sdk\Application\TokenSet;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function print_r;
use function strlen;
use function str_repeat;
use function var_export;

use const NAN;

/** The values of a session and a sign-in, each refusing what it cannot hold. */
final class ValuesTest extends TestCase
{
    /** @return iterable<string, array{string}> */
    public static function localPaths(): iterable
    {
        yield 'the root' => ['/'];
        yield 'a path with a query' => ['/reports?year=2026&q=a%2Fb'];
        yield 'a path with a fragment' => ['/reports#latest'];
        yield 'a path with a colon' => ['/a:b'];
    }

    #[DataProvider('localPaths')]
    public function testALocalPathIsAReturnPath(string $path): void
    {
        self::assertSame($path, ReturnTo::fromPath($path)->path);
    }

    /** @return iterable<string, array{string}> */
    public static function notLocal(): iterable
    {
        yield 'empty' => [''];
        yield 'another host, protocol-relative' => ['//evil.example/x'];
        yield 'another host, by a backslash' => ['/\\evil.example'];
        yield 'an absolute URL' => ['https://evil.example/'];
        yield 'a relative path' => ['reports'];
        yield 'a javascript URL' => ['javascript:alert(1)'];
        yield 'a line break' => ["/reports\r\nSet-Cookie: x=1"];
        yield 'a tab' => ["/\t/evil.example"];
        yield 'a NUL' => ["/reports\0"];
    }

    #[DataProvider('notLocal')]
    public function testAnythingElseIsRefusedNeverRepaired(string $path): void
    {
        $this->expectException(InvalidArgumentException::class);

        ReturnTo::fromPath($path);
    }

    public function testAPersonIsReadFromUserinfoClaims(): void
    {
        $person = Person::fromClaims([
            'sub' => 'usr_1',
            'name' => 'Ada',
            'email' => 'ada@example.com',
            'email_verified' => true,
            'picture' => 42,
        ]);

        self::assertSame('usr_1', $person->sub);
        self::assertSame('Ada', $person->name);
        self::assertTrue($person->emailVerified);
        self::assertNull($person->picture, 'a claim of the wrong type is left out');
    }

    public function testAPersonHasASub(): void
    {
        $this->expectException(InvalidArgumentException::class);

        Person::fromClaims(['sub' => '', 'name' => 'Nobody']);
    }

    /** @return iterable<string, array{callable(): mixed}> */
    public static function refusedValues(): iterable
    {
        yield 'an empty access token' => [static fn (): TokenSet => TokenSet::issued('', 1, null, 'id', [])];
        yield 'an empty ID token' => [static fn (): TokenSet => TokenSet::issued('at', 1, null, '', [])];
        yield 'an empty refresh token' => [static fn (): TokenSet => TokenSet::issued('at', 1, '', 'id', [])];
        yield 'scopes that are not a list' => [
            static fn (): TokenSet => TokenSet::issued('at', 1, null, 'id', ['a' => 'openid']),
        ];
        yield 'a scope that is not a string' => [static fn (): TokenSet => TokenSet::issued('at', 1, null, 'id', [7])];
        yield 'an attempt without a state' => [
            static fn (): SignInAttempt => SignInAttempt::begin('', 'n', 'v', ReturnTo::root()),
        ];
        yield 'an attempt without a verifier' => [
            static fn (): SignInAttempt => SignInAttempt::begin('s', 'n', '', ReturnTo::root()),
        ];
        yield 'an attempt with a negative max age' => [
            static fn (): SignInAttempt => SignInAttempt::begin('s', 'n', 'v', ReturnTo::root(), maxAge: -1),
        ];
        yield 'an index without a sub' => [static fn (): SessionIndex => SessionIndex::of('sid', '')];
        yield 'a session with no lifetime' => [static fn (): Session => self::session(lifetime: 0)];
        yield 'a session whose data is not JSON' => [static fn (): Session => self::session(data: NAN)];
        yield 'a session whose data is over 4 KiB' => [
            static fn (): Session => self::session(data: str_repeat('a', 4095)),
        ];
        yield 'a session restored with its end before its start' => [static fn (): Session => Session::restore(
            Person::fromClaims(['sub' => 'usr_1']),
            null,
            TokenSet::issued('at', 1, null, 'id', []),
            100,
            100,
            100,
            null,
        )];
    }

    /** @param callable(): mixed $value */
    #[DataProvider('refusedValues')]
    public function testEachValueRefusesWhatItCannotHold(callable $value): void
    {
        $this->expectException(InvalidArgumentException::class);

        $value();
    }

    public function testASessionsDataIsAtMost4KibOfJson(): void
    {
        // 4096 bytes once encoded, quotes included.
        $session = self::session(data: str_repeat('a', 4094));

        self::assertSame(4094, strlen((string) $session->data));
        $this->expectException(InvalidArgumentException::class);
        $session->withData(['too much' => str_repeat('a', 4096)]);
    }

    public function testASessionKeepsItsTimesAndMovesOnlyForward(): void
    {
        $session = self::session(lifetime: 3600);

        self::assertSame(1_000, $session->createdAt);
        self::assertSame(4_600, $session->expiresAt);
        self::assertSame(1_000, $session->lastSeenAt);
        self::assertSame(1_500, $session->seenAt(1_500)->lastSeenAt);
        self::assertSame(1_500, $session->seenAt(1_500)->seenAt(1_200)->lastSeenAt);
        $refreshed = $session->withTokens(TokenSet::issued('new', 9_999, 'rt2', 'id', ['openid']));
        self::assertSame('new', $refreshed->tokens->accessToken);
        self::assertSame(4_600, $refreshed->expiresAt, 'a refresh never extends the session');
    }

    public function testNoTokenIsShown(): void
    {
        $tokens = TokenSet::issued('secret-access', 1, 'secret-refresh', 'secret-id', ['openid']);
        $attempt = SignInAttempt::begin('state', 'nonce', 'secret-verifier', ReturnTo::root());

        $shown = print_r($tokens, true) . print_r($attempt, true) . var_export($tokens->__debugInfo(), true);

        self::assertStringNotContainsString('secret', $shown);
        self::assertStringContainsString('openid', $shown);
    }

    private static function session(int $lifetime = 60, mixed $data = null): Session
    {
        return Session::start(
            Person::fromClaims(['sub' => 'usr_1']),
            'sid_1',
            TokenSet::issued('at', 1_300, 'rt', 'id', ['openid']),
            1_000,
            $lifetime,
            $data,
        );
    }
}
