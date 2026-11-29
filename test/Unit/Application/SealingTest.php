<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit\Application;

use Clavia\Sdk\Application\DpopKey;
use Clavia\Sdk\Application\Handle;
use Clavia\Sdk\Application\Person;
use Clavia\Sdk\Application\ReturnTo;
use Clavia\Sdk\Application\Session;
use Clavia\Sdk\Application\SessionKeys;
use Clavia\Sdk\Application\SignInAttempt;
use Clavia\Sdk\Application\TokenSet;
use Clavia\Sdk\Internal\Base64Url;
use Clavia\Sdk\Internal\Sealing;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function json_encode;
use function print_r;
use function str_repeat;
use function str_starts_with;
use function strlen;
use function substr;

use const JSON_THROW_ON_ERROR;

/** Handles, keys and sealed records: a leaked store opens nothing (clavia's `docs/design/sdks.md` §7). */
final class SealingTest extends TestCase
{
    public function testAHandleIs256RandomBitsAndItsDigestIsWhatTheStoreSees(): void
    {
        $handle = Handle::new();

        self::assertSame(43, strlen($handle->value));
        self::assertSame(32, strlen((string) Base64Url::decode($handle->value)));
        self::assertNotSame($handle->value, Handle::new()->value);
        self::assertSame(43, strlen($handle->digest()));
        self::assertNotSame($handle->value, $handle->digest());
        self::assertSame($handle->digest(), Handle::fromCookie($handle->value)?->digest());
        self::assertStringNotContainsString($handle->value, print_r($handle, true));
    }

    /** @return iterable<string, array{string|null}> */
    public static function notHandles(): iterable
    {
        yield 'none' => [null];
        yield 'empty' => [''];
        yield 'too short' => [str_repeat('A', 42)];
        yield 'too long' => [str_repeat('A', 44)];
        yield 'padded' => [str_repeat('A', 42) . '='];
        yield 'another alphabet' => [str_repeat('A', 42) . '+'];
        yield 'not 32 bytes once decoded' => [str_repeat('A', 42) . 'B'];
    }

    #[DataProvider('notHandles')]
    public function testWhatACookieBringsIsCheckedBeforeAnythingIsLookedUp(?string $value): void
    {
        self::assertNull(Handle::fromCookie($value));
    }

    public function testASessionOpensUnderItsOwnHandleOnly(): void
    {
        $keys = SessionKeys::fromKeys([SessionKeys::generate()]);
        $digest = Handle::new()->digest();
        $session = self::session();

        $sealed = Sealing::sealSession($keys, $digest, $session);
        $opened = Sealing::openSession($keys, $digest, $sealed);

        self::assertTrue(str_starts_with($sealed, 'v1.'));
        self::assertStringNotContainsString('secret-access', $sealed);
        self::assertNotNull($opened);
        self::assertSame('usr_1', $opened->person->sub);
        self::assertSame('Ada', $opened->person->name);
        self::assertSame('sid_1', $opened->sid);
        self::assertSame('secret-access', $opened->tokens->accessToken);
        self::assertSame('secret-refresh', $opened->tokens->refreshToken);
        self::assertSame(['openid', 'profile'], $opened->tokens->scopes);
        self::assertSame(['theme' => 'dark', 'n' => [1, 2]], $opened->data);
        self::assertSame($session->expiresAt, $opened->expiresAt);
        // Moved under another handle's digest, it does not open.
        self::assertNull(Sealing::openSession($keys, Handle::new()->digest(), $sealed));
        // Nor as an attempt.
        self::assertNull(Sealing::openAttempt($keys, $digest, $sealed));
    }

    public function testATamperedOrTruncatedRecordDoesNotOpen(): void
    {
        $keys = SessionKeys::fromKeys([SessionKeys::generate()]);
        $digest = Handle::new()->digest();
        $sealed = Sealing::sealSession($keys, $digest, self::session());
        $bytes = (string) Base64Url::decode(substr($sealed, 3));
        $flipped = 'v1.' . Base64Url::encode(
            substr($bytes, 0, 20) . (substr($bytes, 20, 1) ^ "\x01") . substr($bytes, 21),
        );

        self::assertNull(Sealing::openSession($keys, $digest, $flipped));
        self::assertNull(Sealing::openSession($keys, $digest, substr($sealed, 0, 30)));
        self::assertNull(Sealing::openSession($keys, $digest, 'v2.' . substr($sealed, 3)));
        self::assertNull(Sealing::openSession($keys, $digest, 'v1.'));
        self::assertNull(Sealing::openSession($keys, $digest, 'not a record'));
    }

    public function testKeysRotateTheFirstSealsEveryOneOpens(): void
    {
        $old = SessionKeys::generate();
        $new = SessionKeys::generate();
        $digest = Handle::new()->digest();
        $sealedWithOld = Sealing::sealSession(SessionKeys::fromKeys([$old]), $digest, self::session());

        $rotated = SessionKeys::fromKeys([$new, $old]);
        $sealedNow = Sealing::sealSession($rotated, $digest, self::session());

        self::assertNotNull(Sealing::openSession($rotated, $digest, $sealedWithOld), 'the old key still opens');
        self::assertNotNull(
            Sealing::openSession(SessionKeys::fromKeys([$new]), $digest, $sealedNow),
            'the first seals',
        );
        self::assertNull(Sealing::openSession(SessionKeys::fromKeys([$new]), $digest, $sealedWithOld), 'dropped');
        self::assertNull(
            Sealing::openSession(SessionKeys::fromKeys([SessionKeys::generate()]), $digest, $sealedNow),
            'a key not held',
        );
    }

    public function testARecordThatOpensToSomethingElseIsNoSession(): void
    {
        $keys = SessionKeys::fromKeys([SessionKeys::generate()]);
        $digest = Handle::new()->digest();

        $others = ['{"person":{"sub":"usr_1"}}', '[]', '"a string"', 'not json', '{"person":{"sub":""},"tokens":{}}'];
        foreach ($others as $json) {
            $sealed = $keys->seal($json, 'clavia:session:' . $digest);
            self::assertNull(Sealing::openSession($keys, $digest, $sealed), $json);
        }
    }

    public function testAnAttemptOpensUnderItsOwnStateOnly(): void
    {
        $keys = SessionKeys::fromKeys([SessionKeys::generate()]);
        $attempt = SignInAttempt::begin('state-1', 'nonce-1', 'verifier-1', ReturnTo::fromPath('/r'), 'mfa', 300);

        $sealed = Sealing::sealAttempt($keys, $attempt);
        $opened = Sealing::openAttempt($keys, 'state-1', $sealed);

        self::assertNotNull($opened);
        self::assertSame('nonce-1', $opened->nonce);
        self::assertSame('verifier-1', $opened->codeVerifier);
        self::assertSame('/r', $opened->returnTo->path);
        self::assertSame('mfa', $opened->acrValues);
        self::assertSame(300, $opened->maxAge);
        self::assertNull(Sealing::openAttempt($keys, 'state-2', $sealed));
        // An attempt that names another state is not this state's, whatever it was sealed under.
        $other = '{"state":"state-3","nonce":"n","codeVerifier":"v","returnTo":"/","acrValues":null,"maxAge":null}';
        self::assertNull(Sealing::openAttempt($keys, 'state-2', $keys->seal($other, 'clavia:attempt:state-2')));
    }

    public function testTheDpopKeyIsSealedWithTheAttemptAndTheSessionAndOpensAsItWas(): void
    {
        $keys = SessionKeys::fromKeys([SessionKeys::generate()]);
        $digest = Handle::new()->digest();
        $key = DpopKey::generate();
        $attempt = SignInAttempt::begin('state-1', 'nonce-1', 'verifier-1', ReturnTo::root(), dpopKey: $key);
        $tokens = self::session()->tokens;
        $session = self::session()->withTokens(TokenSet::issued(
            $tokens->accessToken,
            $tokens->accessTokenExpiresAt,
            $tokens->refreshToken,
            $tokens->idToken,
            $tokens->scopes,
            $key,
        ));

        $sealedAttempt = Sealing::sealAttempt($keys, $attempt);
        $sealedSession = Sealing::sealSession($keys, $digest, $session);

        $openedAttempt = Sealing::openAttempt($keys, 'state-1', $sealedAttempt);
        $openedSession = Sealing::openSession($keys, $digest, $sealedSession);
        self::assertSame($key->privateJwk(), $openedAttempt?->dpopKey?->privateJwk());
        self::assertSame($key->privateJwk(), $openedSession?->tokens->dpopKey?->privateJwk());
        self::assertStringNotContainsString($key->privateJwk()['d'], $sealedAttempt . $sealedSession);
        // Without DPoP, none; a record from before DPoP, with no such member, opens without one.
        $without = Sealing::sealSession($keys, $digest, self::session());
        self::assertNull(Sealing::openSession($keys, $digest, $without)?->tokens->dpopKey);
        $before = '{"state":"state-4","nonce":"n","codeVerifier":"v","returnTo":"/","acrValues":null,"maxAge":null}';
        $opened = Sealing::openAttempt($keys, 'state-4', $keys->seal($before, 'clavia:attempt:state-4'));
        self::assertNotNull($opened);
        self::assertNull($opened->dpopKey);
    }

    public function testARecordWhoseDpopKeyIsNotOneDoesNotOpen(): void
    {
        $keys = SessionKeys::fromKeys([SessionKeys::generate()]);
        $jwk = DpopKey::generate()->privateJwk();
        $wrongs = ['"a string"', '7', '{}', json_encode(['x' => DpopKey::generate()->x] + $jwk, JSON_THROW_ON_ERROR)];
        foreach ($wrongs as $wrong) {
            $json = '{"state":"state-5","nonce":"n","codeVerifier":"v","returnTo":"/","acrValues":null,"maxAge":null,'
                . '"dpopKey":' . $wrong . '}';
            $sealed = $keys->seal($json, 'clavia:attempt:state-5');
            self::assertNull(Sealing::openAttempt($keys, 'state-5', $sealed), $wrong);
        }
    }

    /** @return iterable<string, array{list<string>}> */
    public static function badKeys(): iterable
    {
        yield 'none' => [[]];
        yield 'too short' => [[Base64Url::encode(str_repeat("\x01", 31))]];
        yield 'too long' => [[Base64Url::encode(str_repeat("\x01", 33))]];
        yield 'padded base64' => [['AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=']];
        yield 'a second one bad' => [[SessionKeys::generate(), 'not-a-key']];
    }

    /** @param list<string> $keys */
    #[DataProvider('badKeys')]
    public function testAKeyThatIsNotOneIsRefusedWithoutBeingShown(array $keys): void
    {
        try {
            SessionKeys::fromKeys($keys);
            self::fail('The keys were accepted.');
        } catch (InvalidArgumentException $error) {
            self::assertMatchesRegularExpression('/session key/i', $error->getMessage());
            foreach ($keys as $key) {
                self::assertStringNotContainsString($key, $error->getMessage());
            }
        }
    }

    public function testTheKeysAreReadFromTheEnvironmentByTheirNamedConstructor(): void
    {
        $one = SessionKeys::generate();
        $two = SessionKeys::generate();
        $digest = Handle::new()->digest();
        $sealed = Sealing::sealSession(SessionKeys::fromKeys([$two]), $digest, self::session());

        $keys = SessionKeys::fromEnvironment(['CLAVIA_SESSION_KEY' => $one . ', ' . $two]);

        self::assertNotNull(Sealing::openSession($keys, $digest, $sealed));
        self::assertStringNotContainsString($one, print_r($keys, true));
        $this->expectException(InvalidArgumentException::class);
        SessionKeys::fromEnvironment(['CLAVIA_SESSION_KEY' => '']);
    }

    private static function session(): Session
    {
        return Session::start(
            Person::fromClaims(['sub' => 'usr_1', 'name' => 'Ada']),
            'sid_1',
            TokenSet::issued('secret-access', 2_000, 'secret-refresh', 'secret-id', ['openid', 'profile']),
            1_000,
            3_600,
            ['theme' => 'dark', 'n' => [1, 2]],
        );
    }
}
