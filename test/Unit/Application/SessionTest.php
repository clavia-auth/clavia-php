<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit\Application;

use Clavia\Sdk\Application\Authentication;
use Clavia\Sdk\Application\CurrentSession;
use Clavia\Sdk\Application\Handle;
use Clavia\Sdk\Application\InMemoryAttemptStore;
use Clavia\Sdk\Application\Person;
use Clavia\Sdk\Application\RequireSession;
use Clavia\Sdk\Application\Routes;
use Clavia\Sdk\Application\Session;
use Clavia\Sdk\Application\SessionKeys;
use Clavia\Sdk\Application\Settings;
use Clavia\Sdk\Application\SignInRefusal;
use Clavia\Sdk\Application\SignInRefused;
use Clavia\Sdk\Discovery;
use Clavia\Sdk\InMemoryReplayCache;
use Clavia\Sdk\Internal\Sealing;
use Clavia\Sdk\Issuer;
use Clavia\Sdk\Test\Unit\Fake\ArrayCache;
use Clavia\Sdk\Test\Unit\Fake\FakeClock;
use Clavia\Sdk\Test\Unit\Fake\RecordingLogger;
use Closure;
use Fiber;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use LogicException;
use Nyholm\Psr7\Factory\Psr17Factory;
use Override;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Psr\Log\LogLevel;

use function array_filter;
use function array_map;
use function array_unique;
use function array_values;
use function array_key_last;
use function count;
use function explode;
use function http_build_query;
use function json_encode;
use function preg_match;
use function rawurlencode;
use function str_repeat;
use function substr;
use function var_export;

use const JSON_THROW_ON_ERROR;

/**
 * Using a session once signed in (clavia's `docs/design/sdks.md` §5.2, §7): `session()`, `accessToken()` and its
 * refresh under the session's lock, against a fake provider that spends a refresh token on its use and revokes the
 * family on a replay, as Clavia does. The ports of `@clavia-auth/core`'s `test/sign-in/session.test.ts`.
 *
 * Requests "in parallel" are fibers: the store's lock suspends a fiber that finds it held, and the provider suspends
 * one while its refresh is in flight, so every request has read the session, and found it due, before the first
 * refresh is answered: what twenty requests in as many processes do.
 */
final class SessionTest extends TestCase
{
    private const string APP = 'https://app.example.test';

    private FakeClock $clock;
    private FakeProvider $provider;
    private RecordingLogger $logger;
    private Psr17Factory $factory;
    private RecordingSessionStore $sessions;
    private SessionKeys $keys;
    private Authentication $authentication;

    #[Override]
    protected function setUp(): void
    {
        $this->clock = new FakeClock();
        $this->provider = new FakeProvider($this->clock->now()->getTimestamp(), clock: $this->clock);
        $this->logger = new RecordingLogger();
        $this->factory = new Psr17Factory();
        $this->sessions = new RecordingSessionStore($this->clock);
        $this->keys = SessionKeys::fromKeys([SessionKeys::generate()]);
        $this->configure(static fn (Settings $settings): Settings => $settings);
    }

    /**
     * @param callable(Settings): Settings $settings
     * @param (callable(Person, array<string, mixed>): (array{data: mixed}|false|null))|null $onSignedIn
     */
    private function configure(callable $settings, ?callable $onSignedIn = null): void
    {
        $issuer = Issuer::fromUrl(FakeProvider::ISSUER);
        $this->authentication = new Authentication(
            $settings(
                Settings::of($issuer, FakeProvider::CLIENT_ID, FakeProvider::CLIENT_SECRET, self::APP, $this->keys),
            ),
            new Discovery(
                $issuer,
                $this->provider,
                $this->factory,
                $this->factory,
                new ArrayCache(),
                $this->clock,
                $this->logger,
            ),
            $this->sessions,
            InMemoryAttemptStore::forDevelopment($this->clock),
            InMemoryReplayCache::forDevelopment($this->clock),
            $this->factory,
            $this->factory,
            $onSignedIn,
        );
    }

    private function get(string $url, ?string $cookie = null): ServerRequestInterface
    {
        $request = $this->factory->createServerRequest(RequestMethodInterface::METHOD_GET, $url);

        return $cookie === null ? $request : $request->withHeader('Cookie', $cookie);
    }

    /**
     * Signs in, and gives the request a browser then sends with its session cookie, and the cookie's handle.
     *
     * @return array{ServerRequestInterface, string}
     */
    private function signIn(): array
    {
        $routes = new Routes($this->authentication);
        $started = $routes->handle($this->get(self::APP . '/auth/sign-in'));
        $attemptCookie = explode(';', $started->getHeader('Set-Cookie')[0] ?? '')[0];
        $callback = $this->provider->authorize($started->getHeaderLine('Location'));
        $done = $routes->handle($this->get($callback, $attemptCookie));
        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $done->getStatusCode());
        $cookie = explode(';', $done->getHeader('Set-Cookie')[1] ?? '')[0];
        self::assertSame(1, preg_match('/^__Host-clavia_session=([\w-]{43})$/D', $cookie, $match));

        return [$this->get(self::APP . '/reports', $cookie), $match[1]];
    }

    private function request(): ServerRequestInterface
    {
        return $this->signIn()[0];
    }

    /** How many refresh requests reached the token endpoint, read afresh. */
    private function refreshes(): int
    {
        return $this->provider->refreshes;
    }

    /** @return list<array{key: string, ttl: int}> what the store was asked to save, read afresh */
    private function saves(): array
    {
        return $this->sessions->saves;
    }

    private function keyOf(string $handle): string
    {
        return (string) Handle::fromCookie($handle)?->digest();
    }

    private function stored(string $handle): ?Session
    {
        $key = $this->keyOf($handle);
        $sealed = $this->sessions->read($key);

        return $sealed === null ? null : Sealing::openSession($this->keys, $key, $sealed);
    }

    private function refusal(ServerRequestInterface $request): SignInRefused
    {
        try {
            $this->authentication->accessToken($request);
        } catch (SignInRefused $refused) {
            return $refused;
        }
        self::fail('The call succeeded.');
    }

    /**
     * Runs each call in its own fiber, as requests in parallel, and gives back what each returned.
     *
     * @param list<Closure(): mixed> $calls
     * @return list<mixed>
     */
    private static function inParallel(array $calls): array
    {
        $fibers = array_map(static fn (Closure $call): Fiber => new Fiber($call), $calls);
        foreach ($fibers as $fiber) {
            $fiber->start();
        }
        do {
            $running = 0;
            foreach ($fibers as $fiber) {
                if ($fiber->isSuspended()) {
                    ++$running;
                    $fiber->resume();
                }
            }
        } while ($running > 0);

        return array_map(static fn (Fiber $fiber): mixed => $fiber->getReturn(), $fibers);
    }

    /**
     * Signs in, then stands 240 seconds on, when the access token is due, the session last seen less than a minute
     * ago: a call goes straight to the token, writing nothing back on the way.
     *
     * @return array{ServerRequestInterface, string}
     */
    private function signedInAndDue(): array
    {
        [$request, $handle] = $this->signIn();
        $this->clock->advance(200);
        self::assertNotNull($this->authentication->session($request));
        $this->clock->advance(40);

        return [$request, $handle];
    }

    // session()

    public function testItTellsWhoIsSignedInTheirScopesAndTheDataAndNeverAToken(): void
    {
        $this->configure(
            static fn (Settings $settings): Settings => $settings,
            static fn (): array => ['data' => ['plan' => 'pro']],
        );

        $session = $this->authentication->session($this->request());

        self::assertInstanceOf(CurrentSession::class, $session);
        self::assertSame('usr_fake', $session->person->sub);
        self::assertSame('Ada Lovelace', $session->person->name);
        self::assertSame(['openid', 'profile', 'email'], $session->scopes);
        self::assertSame(['plan' => 'pro'], $session->data);
        $shown = var_export($session, true) . json_encode($session, JSON_THROW_ON_ERROR);
        foreach ($this->provider->secrets as $secret) {
            self::assertStringNotContainsString($secret, $shown);
        }
    }

    public function testThereIsNoSessionWithoutACookie(): void
    {
        self::assertNull($this->authentication->session($this->get(self::APP . '/reports')));
        self::assertNull($this->authentication->session($this->get(self::APP . '/reports', 'theme=dark')));
    }

    public function testACookieThatIsNotAHandleIsNoSessionAndTheStoreIsNotAsked(): void
    {
        foreach (['../../etc/passwd', str_repeat('A', 42), str_repeat('A', 44), ''] as $value) {
            $request = $this->get(self::APP . '/reports', '__Host-clavia_session=' . $value);

            self::assertNull($this->authentication->session($request), $value);
            self::assertNull($this->authentication->accessToken($request), $value);
        }
        self::assertSame(0, $this->sessions->reads);
    }

    public function testARecordThatDoesNotOpenIsNoSessionTamperedWithOrMovedUnderAnotherHandle(): void
    {
        [$first, $firstHandle] = $this->signIn();
        [$second, $secondHandle] = $this->signIn();
        $secondRecord = (string) $this->sessions->read($this->keyOf($secondHandle));

        $this->sessions->save($this->keyOf($firstHandle), $secondRecord, 60);
        self::assertNull($this->authentication->session($first));
        self::assertNull($this->authentication->accessToken($first));

        $this->sessions->save($this->keyOf($secondHandle), substr($secondRecord, 0, -4) . 'AAAA', 60);
        self::assertNull($this->authentication->session($second));
    }

    public function testItEndsPastItsAbsoluteLifetimeHoweverActive(): void
    {
        $this->configure(
            static fn (Settings $settings): Settings => $settings->withAbsoluteLifetime(600)->withIdleLifetime(300),
        );
        [$request, $handle] = $this->signIn();

        for ($elapsed = 0; $elapsed < 600; $elapsed += 120) {
            self::assertNotNull($this->authentication->session($request), (string) $elapsed);
            $this->clock->advance(120);
        }

        self::assertNull($this->authentication->session($request));
        self::assertNull($this->sessions->read($this->keyOf($handle)));
    }

    public function testItEndsWhenUnusedForLongerThanItsIdleLifetime(): void
    {
        $this->configure(static fn (Settings $settings): Settings => $settings->withIdleLifetime(600));
        [$request, $handle] = $this->signIn();

        $this->clock->advance(599);
        self::assertNotNull($this->authentication->session($request));
        $this->clock->advance(599);
        self::assertNotNull($this->authentication->session($request));
        $this->clock->advance(600);

        self::assertNull($this->authentication->session($request));
        self::assertNull($this->authentication->accessToken($request));
        self::assertNull($this->sessions->read($this->keyOf($handle)));
    }

    public function testTheSessionsOwnTimesDecideWhateverTheStoreKeeps(): void
    {
        // A store that keeps a record longer than it was asked to (a TTL running late, or an application's own).
        $this->configure(
            static fn (Settings $settings): Settings => $settings->withAbsoluteLifetime(900)->withIdleLifetime(600),
        );
        [$idle, $idleHandle] = $this->signIn();
        [$active, $activeHandle] = $this->signIn();
        foreach ([$idleHandle, $activeHandle] as $handle) {
            $key = $this->keyOf($handle);
            $this->sessions->save($key, (string) $this->sessions->read($key), 86_400);
        }

        $this->clock->advance(500);
        self::assertNotNull($this->authentication->session($active));
        $this->clock->advance(100);
        self::assertNull($this->authentication->session($idle), 'unused for its idle lifetime');
        self::assertNull($this->sessions->read($this->keyOf($idleHandle)));

        $key = $this->keyOf($activeHandle);
        $this->sessions->save($key, (string) $this->sessions->read($key), 86_400);
        $this->clock->advance(300);
        self::assertNull($this->authentication->session($active), 'past its absolute lifetime');
        self::assertNull($this->sessions->read($key));
    }

    public function testItWritesWhenItWasLastSeenBackAtMostOnceAMinuteAndNeverPastItsEnd(): void
    {
        $this->configure(
            static fn (Settings $settings): Settings => $settings->withAbsoluteLifetime(600)->withIdleLifetime(600),
        );
        [$request, $handle] = $this->signIn();
        $signedInAt = $this->clock->now()->getTimestamp();

        $this->authentication->session($request);
        $this->clock->advance(30);
        $this->authentication->session($request);
        $this->clock->advance(29);
        $this->authentication->accessToken($request);
        self::assertSame([], $this->saves());

        $this->clock->advance(2);
        self::inParallel([
            fn (): ?CurrentSession => $this->authentication->session($request),
            fn (): ?CurrentSession => $this->authentication->session($request),
        ]);

        // 61 seconds in, 539 are left of the session's 600.
        self::assertSame([['key' => $this->keyOf($handle), 'ttl' => 539]], $this->saves());
        self::assertSame($signedInAt + 61, $this->stored($handle)?->lastSeenAt);
    }

    public function testItKeepsTheSessionForItsIdleLifetimeAtEachWrite(): void
    {
        $this->configure(static fn (Settings $settings): Settings => $settings->withIdleLifetime(3_600));
        $request = $this->request();

        $this->clock->advance(120);
        $this->authentication->session($request);

        self::assertSame(3_600, $this->saves()[0]['ttl'] ?? null);
    }

    // accessToken()

    public function testThereIsNoAccessTokenWithoutASession(): void
    {
        self::assertNull($this->authentication->accessToken($this->get(self::APP . '/reports')));
    }

    public function testItHandsOutTheTokenWhileItHasMoreThanAMinuteLeftWithoutRefreshing(): void
    {
        $request = $this->request();

        $first = $this->authentication->accessToken($request);
        $this->clock->advance(239);
        $second = $this->authentication->accessToken($request);

        self::assertMatchesRegularExpression('/^at_/', (string) $first);
        self::assertSame($first, $second);
        self::assertSame(0, $this->refreshes());
    }

    public function testItRefreshesAMinuteAheadOfTheTokensExpiry(): void
    {
        $request = $this->request();
        $before = $this->authentication->accessToken($request);
        $this->clock->advance(240);

        $after = $this->authentication->accessToken($request);

        self::assertSame(1, $this->refreshes());
        self::assertMatchesRegularExpression('/^at_/', (string) $after);
        self::assertNotSame($before, $after);
        $refresh = $this->provider->requestsTo(FakeProvider::TOKEN)[1]['form'] ?? [];
        self::assertSame('refresh_token', $refresh['grant_type'] ?? null);
        self::assertArrayNotHasKey('client_secret', $refresh);
    }

    public function testTwentyCallsInParallelMakeOneRefreshEveryOneTakesTheNewTokenAndTheSessionSurvives(): void
    {
        [$request, $handle] = $this->signedInAndDue();
        $before = $this->stored($handle);
        $this->provider->suspendRefresh = true;
        $reads = $this->sessions->reads;

        $calls = [];
        for ($i = 0; $i < 20; ++$i) {
            $calls[] = fn (): ?string => $this->authentication->accessToken($request);
        }
        $tokens = self::inParallel($calls);

        self::assertSame(1, $this->refreshes(), 'one refresh request reached the token endpoint');
        self::assertCount(1, array_unique($tokens));
        self::assertMatchesRegularExpression('/^at_/', (string) $tokens[0]);
        self::assertNotSame($before?->tokens->accessToken, $tokens[0]);
        // Every one read the session before the refresh was answered, then again under the lock.
        self::assertSame(40, $this->sessions->reads - $reads);
        $after = $this->stored($handle);
        self::assertNotNull($after);
        self::assertSame($tokens[0], $after->tokens->accessToken);
        self::assertSame($this->clock->now()->getTimestamp(), $after->lastSeenAt, 'a refresh is a use');
        self::assertNotNull($this->authentication->session($request));

        // The rotated refresh token is the one kept: the next refresh works.
        $this->clock->advance(240);
        $next = $this->authentication->accessToken($request);
        self::assertMatchesRegularExpression('/^at_/', (string) $next);
        self::assertNotSame($tokens[0], $next);
        self::assertSame(2, $this->refreshes());
    }

    public function testItKeepsTheRefreshTokenWhenTheIssuerDoesNotRotateIt(): void
    {
        $this->provider->rotateRefreshTokens = false;
        [$request, $handle] = $this->signIn();
        $refreshToken = $this->stored($handle)?->tokens->refreshToken;

        for ($refresh = 1; $refresh <= 3; ++$refresh) {
            $this->clock->advance(240);
            self::assertMatchesRegularExpression('/^at_/', (string) $this->authentication->accessToken($request));
            self::assertSame($refresh, $this->refreshes());
        }
        self::assertSame($refreshToken, $this->stored($handle)?->tokens->refreshToken);
    }

    public function testItKeepsTheIdTokenAndTheScopesTheIssuerDoesNotSendAgainAndTakesThoseItDoes(): void
    {
        $this->provider->refreshIdToken = false;
        [$request, $handle] = $this->signIn();
        $idToken = $this->stored($handle)?->tokens->idToken;
        $this->clock->advance(240);
        $this->provider->tokenAnswer = ['scope' => null];

        $this->authentication->accessToken($request);

        $session = $this->stored($handle);
        self::assertSame($idToken, $session?->tokens->idToken);
        self::assertSame(['openid', 'profile', 'email'], $session?->tokens->scopes);
        self::assertSame($this->clock->now()->getTimestamp() + 300, $session?->tokens->accessTokenExpiresAt);
        self::assertSame($this->clock->now()->getTimestamp(), $session?->lastSeenAt);

        $this->provider->refreshIdToken = true;
        $this->clock->advance(240);
        $this->provider->tokenAnswer = ['scope' => 'openid profile'];
        $this->authentication->accessToken($request);

        self::assertSame(['openid', 'profile'], $this->authentication->session($request)?->scopes);
        self::assertNotSame($idToken, $this->stored($handle)?->tokens->idToken);
    }

    public function testAnInvalidGrantEndsTheSession(): void
    {
        [$request, $handle] = $this->signIn();
        $this->clock->advance(240);
        $this->provider->tokenError = [
            'error' => 'invalid_grant',
            'status' => StatusCodeInterface::STATUS_BAD_REQUEST,
        ];

        self::assertNull($this->authentication->accessToken($request));

        self::assertNull($this->sessions->read($this->keyOf($handle)));
        self::assertNull($this->authentication->session($request));
        $ended = array_values(array_filter(
            $this->logger->lines,
            static fn (array $line): bool => $line['level'] === LogLevel::INFO,
        ));
        self::assertCount(1, $ended);
        self::assertSame('A session ended: the issuer refused its refresh token.', $ended[0]['message']);
        self::assertSame(['kind' => 'SignInRefused', 'code' => 'invalid_grant'], $ended[0]['context']);
    }

    public function testARefreshTokenSpentElsewhereEndsTheSession(): void
    {
        [$request, $handle] = $this->signIn();
        $refreshToken = (string) $this->stored($handle)?->tokens->refreshToken;
        $this->clock->advance(240);
        // Someone else presented the same refresh token first: Clavia spent it, and revokes its family on the replay.
        $this->provider->sendRequest(
            $this->factory->createRequest(RequestMethodInterface::METHOD_POST, FakeProvider::TOKEN)
                ->withBody($this->factory->createStream(http_build_query([
                    'grant_type' => 'refresh_token',
                    'refresh_token' => $refreshToken,
                    'client_id' => FakeProvider::CLIENT_ID,
                    'client_secret' => FakeProvider::CLIENT_SECRET,
                ]))),
        );

        self::assertNull($this->authentication->accessToken($request));
        self::assertNull($this->authentication->session($request));
    }

    public function testAFailedRefreshKeepsTheSessionWhenTheIssuerCannotBeReachedAndRefreshesOnceItCan(): void
    {
        [$request, $handle] = $this->signIn();
        $before = $this->stored($handle);
        $this->clock->advance(240);
        $this->provider->down = [FakeProvider::TOKEN];

        self::assertSame(SignInRefusal::Unreachable, $this->refusal($request)->reason);
        self::assertNotNull($this->authentication->session($request));
        self::assertSame($before?->tokens->refreshToken, $this->stored($handle)?->tokens->refreshToken);

        $this->provider->down = [];
        self::assertMatchesRegularExpression('/^at_/', (string) $this->authentication->accessToken($request));
        self::assertSame(1, $this->refreshes(), 'the first never reached the endpoint');
    }

    /** @return iterable<string, array{string, int, string|null}> the error, its status, and the code kept */
    public static function otherErrors(): iterable
    {
        yield 'invalid_request' => ['invalid_request', StatusCodeInterface::STATUS_BAD_REQUEST, 'invalid_request'];
        yield 'invalid_client' => ['invalid_client', StatusCodeInterface::STATUS_UNAUTHORIZED, 'invalid_client'];
        yield 'server_error, 500' => ['server_error', StatusCodeInterface::STATUS_INTERNAL_SERVER_ERROR, null];
        yield 'invalid_grant, 500' => ['invalid_grant', StatusCodeInterface::STATUS_INTERNAL_SERVER_ERROR, null];
        yield 'invalid_grant and a newline' => ["invalid_grant\n", StatusCodeInterface::STATUS_BAD_REQUEST, null];
        yield 'invalid_grant and a quote' => ['invalid_grant"', StatusCodeInterface::STATUS_BAD_REQUEST, null];
    }

    #[DataProvider('otherErrors')]
    public function testAFailedRefreshKeepsTheSessionWhenTheIssuerAnswersAnotherError(
        string $error,
        int $status,
        ?string $code,
    ): void {
        [$request, $handle] = $this->signIn();
        $before = $this->stored($handle);
        $this->clock->advance(240);
        $this->provider->tokenError = ['error' => $error, 'status' => $status];

        $refused = $this->refusal($request);

        self::assertSame(SignInRefusal::ProviderError, $refused->reason);
        self::assertSame($code, $refused->errorCode);
        self::assertNotNull($this->authentication->session($request));
        self::assertSame($before?->tokens->accessToken, $this->stored($handle)?->tokens->accessToken);
        // The refresh token was not spent: the next call refreshes with it.
        self::assertMatchesRegularExpression('/^at_/', (string) $this->authentication->accessToken($request));
        self::assertNotSame($before?->tokens->accessToken, $this->stored($handle)?->tokens->accessToken);
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function badAnswers(): iterable
    {
        yield 'no access token' => [['access_token' => null]];
        yield 'an empty access token' => [['access_token' => '']];
        yield 'a DPoP token' => [['token_type' => 'DPoP']];
        yield 'no token type' => [['token_type' => null]];
        yield 'a negative lifetime' => [['expires_in' => -1]];
        yield 'a lifetime as a string' => [['expires_in' => '300']];
        yield 'an empty refresh token' => [['refresh_token' => '']];
        yield 'a refresh token that is no string' => [['refresh_token' => 7]];
        yield 'a scope that is no string' => [['scope' => ['openid']]];
        yield 'an empty ID token' => [['id_token' => '']];
    }

    /** @param array<string, mixed> $answer */
    #[DataProvider('badAnswers')]
    public function testARefreshAnswerThatDoesNotCheckOutIsAProviderErrorAndKeepsTheSession(array $answer): void
    {
        [$request, $handle] = $this->signIn();
        $before = $this->stored($handle);
        $this->clock->advance(240);
        $this->provider->tokenAnswer = $answer;

        self::assertSame(SignInRefusal::ProviderError, $this->refusal($request)->reason);

        self::assertSame($before?->tokens->accessToken, $this->stored($handle)?->tokens->accessToken);
        self::assertNotNull($this->authentication->session($request));
    }

    /**
     * An ID token a refresh returns that fails the sign-in's checks, or OpenID Connect Core §12.2's against the one it
     * replaces, with the check it fails.
     *
     * @return iterable<string, array{array{claims?: array<string, mixed>, signedWith?: string}, string}>
     */
    public static function badIdTokens(): iterable
    {
        yield 'naming someone else' => [['claims' => ['sub' => 'usr_someone_else']], 'subject'];
        yield 'signed by a key the issuer never published' => [['signedWith' => 'foreign'], 'signature'];
        yield 'signed in another algorithm than the client\'s' => [['signedWith' => 'ec'], 'signature'];
        yield 'for another client' => [['claims' => ['aud' => 'another-app']], 'audience'];
        yield 'for this client and another' => [
            ['claims' => ['aud' => ['app', 'reports'], 'azp' => 'app']],
            'audience',
        ];
        yield 'with an azp the first had not' => [['claims' => ['azp' => 'app']], 'azp'];
        yield 'from another issuer' => [['claims' => ['iss' => 'https://elsewhere.example.test']], 'issuer'];
        yield 'expired' => [['claims' => ['exp' => 1]], 'exp'];
        yield 'from a later sign-in' => [['claims' => ['auth_time' => 1]], 'auth_time'];
        yield 'without the auth_time the first had' => [['claims' => ['auth_time' => null]], 'auth_time'];
    }

    /** @param array{claims?: array<string, mixed>, signedWith?: string} $tampering */
    #[DataProvider('badIdTokens')]
    public function testARefreshedIdTokenThatFailsItsChecksEndsTheSessionAndRevokesTheNewRefreshToken(
        array $tampering,
        string $check,
    ): void {
        [$request, $handle] = $this->signIn();
        $this->clock->advance(240);
        $this->provider->idToken = $tampering;

        self::assertNull($this->authentication->accessToken($request));

        self::assertSame(1, $this->refreshes());
        self::assertNull($this->sessions->read($this->keyOf($handle)));
        self::assertNull($this->authentication->session($request));
        self::assertNull($this->authentication->idToken($request));
        $this->assertTheRefreshedTokenWasRevoked();
        $this->assertEndedBy('provider_error', $check);
    }

    public function testARefreshedIdTokenThatIsNoJwtEndsTheSession(): void
    {
        [$request, $handle] = $this->signIn();
        $this->clock->advance(240);
        $this->provider->tokenAnswer = ['id_token' => 'not-a-jwt'];

        self::assertNull($this->authentication->accessToken($request));

        self::assertNull($this->sessions->read($this->keyOf($handle)));
        $this->assertTheRefreshedTokenWasRevoked();
        $this->assertEndedBy('provider_error', 'signature');
    }

    public function testARefreshedIdTokenWhoseKeysCannotBeReadEndsTheSession(): void
    {
        [$request, $handle] = $this->signIn();
        $this->clock->advance(240);
        // Another process, which holds none of the issuer's keys, and cannot fetch them.
        $this->configure(static fn (Settings $settings): Settings => $settings);
        $this->provider->down = [FakeProvider::JWKS];

        self::assertNull($this->authentication->accessToken($request));

        self::assertNull($this->sessions->read($this->keyOf($handle)));
        $this->assertTheRefreshedTokenWasRevoked();
        $this->assertEndedBy('unreachable', 'keys');
    }

    public function testARefreshedIdTokenNamingTheSameSignInIsKept(): void
    {
        [$request, $handle] = $this->signIn();
        $first = (string) $this->stored($handle)?->tokens->idToken;
        $this->clock->advance(240);
        // The same audience, written as a list: the same, as RFC 7519 §4.1.3 reads it.
        $this->provider->idToken = ['claims' => ['aud' => ['app']]];

        self::assertMatchesRegularExpression('/^at_/', (string) $this->authentication->accessToken($request));

        $kept = $this->authentication->idToken($request);
        self::assertNotNull($kept);
        self::assertNotSame($first, $kept);
        self::assertSame($kept, $this->stored($handle)?->tokens->idToken);
        self::assertSame([], $this->provider->revokedTokens);
    }

    private function assertTheRefreshedTokenWasRevoked(): void
    {
        // The refresh token the refresh returned, rotated: the one before it was spent by the refresh itself.
        $revoked = $this->provider->revokedTokens;
        self::assertCount(1, $revoked);
        self::assertMatchesRegularExpression('/^rt_/', $revoked[0]);
        self::assertNotContains($revoked[0], array_map(
            static fn (array $request): string => (string) ($request['form']['refresh_token'] ?? ''),
            $this->provider->requestsTo(FakeProvider::TOKEN),
        ));
    }

    private function assertEndedBy(string $reason, string $check): void
    {
        $ended = array_values(array_filter(
            $this->logger->lines,
            static fn (array $line): bool => $line['message']
                === 'A session ended: the ID token a refresh returned failed its {check} check.',
        ));
        self::assertCount(1, $ended);
        self::assertSame(LogLevel::WARNING, $ended[0]['level']);
        self::assertSame(['kind' => 'SignInRefused', 'reason' => $reason, 'check' => $check], $ended[0]['context']);
    }

    public function testARefreshedIdTokenNeedsNoNonce(): void
    {
        $request = $this->request();
        $this->clock->advance(240);
        $this->provider->idToken = ['claims' => ['nonce' => 'whatever-it-is']];

        self::assertMatchesRegularExpression('/^at_/', (string) $this->authentication->accessToken($request));
    }

    // idToken()

    public function testItHandsOutTheSessionsIdToken(): void
    {
        [$request, $handle] = $this->signIn();

        $idToken = $this->authentication->idToken($request);

        self::assertNotNull($idToken);
        self::assertSame($this->stored($handle)?->tokens->idToken, $idToken);
        self::assertSame(3, count(explode('.', $idToken)));
    }

    public function testThereIsNoIdTokenWithoutASession(): void
    {
        self::assertNull($this->authentication->idToken($this->get(self::APP . '/reports')));
    }

    public function testThereIsNoIdTokenOnceTheSessionEnded(): void
    {
        $this->configure(
            static fn (Settings $settings): Settings => $settings->withAbsoluteLifetime(300)->withIdleLifetime(300),
        );
        [$request, $handle] = $this->signIn();
        $this->clock->advance(300);

        self::assertNull($this->authentication->idToken($request));
        self::assertNull($this->sessions->read($this->keyOf($handle)));
    }

    public function testItHandsOutTheIdTokenPastItsExpiryAndRefreshesNothing(): void
    {
        [$request, $handle] = $this->signIn();
        $idToken = $this->stored($handle)?->tokens->idToken;
        // Past the ID token's exp and the access token's: still the record of the sign-in.
        $this->clock->advance(600);

        self::assertSame($idToken, $this->authentication->idToken($request));
        self::assertSame(0, $this->refreshes());
        self::assertSame($this->clock->now()->getTimestamp(), $this->stored($handle)?->lastSeenAt, 'read as session()');
    }

    public function testARefreshWithoutAnIdTokenKeepsTheOldOne(): void
    {
        $this->provider->refreshIdToken = false;
        [$request, $handle] = $this->signIn();
        $idToken = $this->authentication->idToken($request);
        $this->clock->advance(240);

        self::assertNotNull($this->authentication->accessToken($request));

        self::assertSame(1, $this->refreshes());
        self::assertSame($idToken, $this->authentication->idToken($request));
    }

    public function testARefreshWithAnIdTokenKeepsTheNewOne(): void
    {
        [$request, $handle] = $this->signIn();
        $idToken = $this->authentication->idToken($request);
        $this->clock->advance(240);

        self::assertNotNull($this->authentication->accessToken($request));

        $kept = $this->authentication->idToken($request);
        self::assertNotNull($kept);
        self::assertNotSame($idToken, $kept);
        self::assertSame($kept, $this->stored($handle)?->tokens->idToken);
    }

    public function testASessionWithoutARefreshTokenEndsWithItsAccessToken(): void
    {
        $this->provider->tokenAnswer = ['refresh_token' => null];
        [$request, $handle] = $this->signIn();
        $this->clock->advance(239);
        self::assertNotNull($this->authentication->accessToken($request));
        $this->clock->advance(1);

        self::assertNull($this->authentication->accessToken($request));

        self::assertSame(0, $this->refreshes());
        self::assertNull($this->sessions->read($this->keyOf($handle)));
    }

    public function testARefreshedSessionIsKeptNoLongerThanItsAbsoluteLifetime(): void
    {
        $this->configure(
            static fn (Settings $settings): Settings => $settings->withAbsoluteLifetime(300)->withIdleLifetime(300),
        );
        [$request, $handle] = $this->signIn();
        $this->clock->advance(240);

        $this->authentication->accessToken($request);

        self::assertSame(1, $this->refreshes());
        self::assertSame(60, $this->saves()[array_key_last($this->saves()) ?? 0]['ttl'] ?? null);
        $this->clock->advance(60);
        self::assertNull($this->authentication->session($request));
        self::assertNull($this->authentication->accessToken($request));
        self::assertSame(1, $this->refreshes());
    }

    public function testItRefreshesNothingForASessionThatHasEnded(): void
    {
        $this->configure(
            static fn (Settings $settings): Settings => $settings->withAbsoluteLifetime(300)->withIdleLifetime(300),
        );
        $request = $this->request();
        $this->clock->advance(300);

        self::assertNull($this->authentication->accessToken($request));
        self::assertSame(0, $this->refreshes());
    }

    public function testARefreshThatFinishesAfterTheSessionEndedDoesNotBringItBack(): void
    {
        [$request, $handle] = $this->signedInAndDue();
        $this->provider->suspendRefresh = true;

        $tokens = self::inParallel([
            fn (): ?string => $this->authentication->accessToken($request),
            // A sign-out, or a back-channel logout, while the refresh is in flight.
            fn (): ?string => $this->sessions->destroy($this->keyOf($handle)),
        ]);

        self::assertMatchesRegularExpression('/^at_/', (string) $tokens[0]);
        self::assertNull($this->sessions->read($this->keyOf($handle)));
        self::assertNull($this->authentication->session($request));
    }

    public function testWritingWhenItWasLastSeenNeverPutsBackTokensARefreshHasJustReplaced(): void
    {
        [$request, $handle] = $this->signedInAndDue();
        $this->provider->suspendRefresh = true;

        $answers = self::inParallel([
            // Refreshes, and is in flight holding the lock...
            fn (): ?string => $this->authentication->accessToken($request),
            // ...while a minute goes by...
            function (): null {
                $this->clock->advance(60);

                return null;
            },
            // ...and another request, having read the tokens about to be replaced, writes when it was last seen.
            fn (): ?CurrentSession => $this->authentication->session($request),
        ]);

        self::assertMatchesRegularExpression('/^at_/', (string) $answers[0]);
        self::assertSame($answers[0], $this->stored($handle)?->tokens->accessToken);
        self::assertSame($answers[0], $this->authentication->accessToken($request));
        self::assertSame(1, $this->refreshes());
    }

    public function testNoTokenSecretOrDescriptionReachesALogLineOrAnError(): void
    {
        $request = $this->request();
        $seen = [];
        $errors = [
            ['invalid_request', StatusCodeInterface::STATUS_BAD_REQUEST],
            ['server_error', StatusCodeInterface::STATUS_INTERNAL_SERVER_ERROR],
            ['invalid_grant', StatusCodeInterface::STATUS_BAD_REQUEST],
        ];
        foreach ($errors as [$error, $status]) {
            $this->clock->advance(240);
            $this->provider->tokenError = ['error' => $error, 'status' => $status];
            try {
                $this->authentication->accessToken($request);
            } catch (SignInRefused $refused) {
                for ($thrown = $refused; $thrown !== null; $thrown = $thrown->getPrevious()) {
                    $seen[] = $thrown->getMessage();
                }
            }
        }

        self::assertNotSame([], $this->logger->lines);
        foreach ($this->logger->lines as $line) {
            $seen[] = $line['message'] . json_encode($line['context'], JSON_THROW_ON_ERROR);
        }
        foreach ($seen as $text) {
            foreach ($this->provider->secrets as $secret) {
                self::assertStringNotContainsString($secret, $text);
            }
        }
    }

    public function testTheHandleNeverChanges(): void
    {
        [$request, $handle] = $this->signIn();
        $created = $this->sessions->created;

        for ($i = 0; $i < 3; ++$i) {
            $this->clock->advance(240);
            self::assertNotNull($this->authentication->accessToken($request));
        }

        self::assertSame(3, $this->refreshes());
        self::assertSame($created, $this->sessions->created);
        foreach ($this->saves() as $save) {
            self::assertSame($this->keyOf($handle), $save['key']);
        }
    }

    public function testANestedLockIsRefusedRatherThanWaitedOn(): void
    {
        [$request, $handle] = $this->signedInAndDue();

        $this->expectException(LogicException::class);
        $this->sessions->exclusively(
            $this->keyOf($handle),
            fn (): ?string => $this->authentication->accessToken($request),
        );
    }

    // RequireSession

    /** @return array{ResponseInterface, ServerRequestInterface|null} the answer, and the request the handler got */
    private function through(RequireSession $middleware, ServerRequestInterface $request): array
    {
        $handler = new class ($this->factory) implements RequestHandlerInterface {
            public ?ServerRequestInterface $handled = null;

            public function __construct(private readonly Psr17Factory $factory)
            {
            }

            #[Override]
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                $this->handled = $request;

                return $this->factory->createResponse(StatusCodeInterface::STATUS_OK);
            }
        };

        return [$middleware->process($request, $handler), $handler->handled];
    }

    public function testRequireSessionPassesTheSessionOnAsARequestAttribute(): void
    {
        $request = $this->request();

        [$response, $handled] = $this->through(new RequireSession($this->authentication, $this->factory), $request);

        self::assertSame(StatusCodeInterface::STATUS_OK, $response->getStatusCode());
        $session = $handled?->getAttribute(RequireSession::ATTRIBUTE);
        self::assertInstanceOf(CurrentSession::class, $session);
        self::assertSame('usr_fake', $session->person->sub);
        self::assertSame(CurrentSession::class, RequireSession::ATTRIBUTE);
    }

    public function testRequireSessionSendsABrowserWithoutASessionToSignInAndBackToThePageItAskedFor(): void
    {
        $this->configure(static fn (Settings $settings): Settings => $settings->withBase('/account'));
        $middleware = new RequireSession($this->authentication, $this->factory);

        [$response, $handled] = $this->through($middleware, $this->get(self::APP . '/reports/2026?tab=a%20b&x=1'));

        self::assertNull($handled);
        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $response->getStatusCode());
        self::assertSame(
            self::APP . '/account/sign-in?return_to=' . rawurlencode('/reports/2026?tab=a%20b&x=1'),
            $response->getHeaderLine('Location'),
        );
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertFalse($response->hasHeader('Set-Cookie'));
    }

    public function testRequireSessionSendsASessionThatEndedToSignIn(): void
    {
        $this->configure(static fn (Settings $settings): Settings => $settings->withIdleLifetime(600));
        $request = $this->request();
        $this->clock->advance(600);

        [$response, $handled] = $this->through(new RequireSession($this->authentication, $this->factory), $request);

        self::assertNull($handled);
        self::assertSame(self::APP . '/auth/sign-in?return_to=%2Freports', $response->getHeaderLine('Location'));
    }

    /** @return iterable<string, array{string}> */
    public static function foreignPaths(): iterable
    {
        yield 'another host' => ['//evil.example/reports'];
        yield 'another host, by a backslash' => ['/\\evil.example/reports'];
        yield 'a control character' => ["/reports\r\nLocation: //evil.example"];
        yield 'no leading slash' => ['reports'];
    }

    #[DataProvider('foreignPaths')]
    public function testRequireSessionNeverReturnsToAPathThatIsNotLocal(string $path): void
    {
        $request = $this->factory->createServerRequest(RequestMethodInterface::METHOD_GET, self::APP)
            ->withUri(new RawPathUri($this->factory->createUri(self::APP)->withQuery('tab=2'), $path));

        [$response] = $this->through(new RequireSession($this->authentication, $this->factory), $request);

        self::assertSame(self::APP . '/auth/sign-in?return_to=%2F', $response->getHeaderLine('Location'));
    }
}
