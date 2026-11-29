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
use Clavia\Sdk\Application\Handle;
use Clavia\Sdk\Application\InMemoryAttemptStore;
use Clavia\Sdk\Application\Routes;
use Clavia\Sdk\Application\Session;
use Clavia\Sdk\Application\SessionKeys;
use Clavia\Sdk\Application\Settings;
use Clavia\Sdk\ClientAuthentication;
use Clavia\Sdk\Discovery;
use Clavia\Sdk\Environment;
use Clavia\Sdk\InMemoryReplayCache;
use Clavia\Sdk\Internal\Sealing;
use Clavia\Sdk\Issuer;
use Clavia\Sdk\Test\Unit\Fake\ArrayCache;
use Clavia\Sdk\Test\Unit\Fake\FakeClock;
use Clavia\Sdk\Test\Unit\Fake\RecordingLogger;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Nyholm\Psr7\Factory\Psr17Factory;
use Override;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

use function array_filter;
use function array_keys;
use function array_values;
use function base64_encode;
use function explode;
use function json_encode;
use function parse_str;
use function parse_url;
use function preg_match;
use function str_repeat;
use function str_starts_with;
use function strtok;
use function urlencode;

use const JSON_THROW_ON_ERROR;
use const PHP_URL_QUERY;

/**
 * Signing out (clavia's `docs/design/sdks.md` §5.3, §7 _A session is fixed by nobody_): `POST` only, from the
 * application's own origin, the session ended first, its refresh token revoked (RFC 7009) best effort, and the
 * browser sent to the issuer's end-session endpoint (OpenID Connect RP-Initiated Logout 1.0). The ports of
 * `@clavia-auth/core`'s `test/sign-in/sign-out.test.ts`.
 */
final class SignOutTest extends TestCase
{
    private const string APP = 'https://app.example.test';

    private FakeClock $clock;
    private FakeProvider $provider;
    private RecordingLogger $logger;
    private Psr17Factory $factory;
    private RecordingSessionStore $sessions;
    private ArrayCache $cache;
    private SessionKeys $keys;
    private Authentication $authentication;
    private Routes $routes;

    #[Override]
    protected function setUp(): void
    {
        $this->clock = new FakeClock();
        $this->provider = new FakeProvider($this->clock->now()->getTimestamp(), clock: $this->clock);
        $this->logger = new RecordingLogger();
        $this->factory = new Psr17Factory();
        $this->sessions = new RecordingSessionStore($this->clock);
        $this->cache = new ArrayCache();
        $this->keys = SessionKeys::fromKeys([SessionKeys::generate()]);
        $this->configure(static fn (Settings $settings): Settings => $settings);
    }

    /** @param callable(Settings): Settings $settings */
    private function configure(
        callable $settings,
        ClientAuthentication $clientAuthentication = ClientAuthentication::ClientSecretBasic,
        string $appUrl = self::APP,
        Environment $environment = Environment::Production,
    ): void {
        $issuer = Issuer::fromUrl(FakeProvider::ISSUER, $environment);
        $this->authentication = new Authentication(
            $settings(Settings::of(
                $issuer,
                FakeProvider::CLIENT_ID,
                FakeProvider::CLIENT_SECRET,
                $appUrl,
                $this->keys,
                $clientAuthentication,
            )),
            new Discovery(
                $issuer,
                $this->provider,
                $this->factory,
                $this->factory,
                $this->cache,
                $this->clock,
                $this->logger,
            ),
            $this->sessions,
            InMemoryAttemptStore::forDevelopment($this->clock),
            InMemoryReplayCache::forDevelopment($this->clock),
            $this->factory,
            $this->factory,
        );
        $this->routes = new Routes($this->authentication);
    }

    private function get(string $url, ?string $cookie = null): ServerRequestInterface
    {
        $request = $this->factory->createServerRequest(RequestMethodInterface::METHOD_GET, $url);

        return $cookie === null ? $request : $request->withHeader('Cookie', $cookie);
    }

    /**
     * Signs in, and gives the session cookie the browser then holds (`name=handle`) and its handle.
     *
     * @return array{string, string}
     */
    private function signIn(string $app = self::APP, string $cookieName = '__Host-clavia_session'): array
    {
        $started = $this->routes->handle($this->get($app . '/auth/sign-in'));
        $attemptCookie = explode(';', $started->getHeader('Set-Cookie')[0] ?? '')[0];
        $callback = $this->provider->authorize($started->getHeaderLine('Location'));
        $done = $this->routes->handle($this->get($callback, $attemptCookie));
        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $done->getStatusCode());
        $cookie = explode(';', $done->getHeader('Set-Cookie')[1] ?? '')[0];
        self::assertSame(1, preg_match('/^' . $cookieName . '=([\w-]{43})$/D', $cookie, $match));

        return [$cookie, $match[1]];
    }

    /** `POST {base}/sign-out` from the application's own origin unless \$origin says otherwise (null: none). */
    private function signOut(
        ?string $cookie = null,
        ?string $origin = self::APP,
        string $method = RequestMethodInterface::METHOD_POST,
        string $app = self::APP,
    ): ResponseInterface {
        $request = $this->factory->createServerRequest($method, $app . '/auth/sign-out');
        if ($origin !== null) {
            $request = $request->withHeader('Origin', $origin);
        }
        if ($cookie !== null) {
            $request = $request->withHeader('Cookie', $cookie);
        }

        return $this->routes->handle($request);
    }

    public function testAnApplicationOnAnotherPortSignsOutFromItsOwnOrigin(): void
    {
        // The Origin a browser sends carries a port that is not the scheme's default: appUrl keeps it, and they match.
        $app = 'https://app.example.test:8443';
        $this->configure(static fn (Settings $settings): Settings => $settings, appUrl: $app);
        [$cookie, $handle] = $this->signIn($app);

        $response = $this->signOut($cookie, $app, app: $app);

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $response->getStatusCode());
        self::assertNull($this->stored($handle));
    }

    private function stored(string $handle): ?Session
    {
        $key = (string) Handle::fromCookie($handle)?->digest();
        $sealed = $this->sessions->read($key);

        return $sealed === null ? null : Sealing::openSession($this->keys, $key, $sealed);
    }

    /** Whether \$response clears the session cookie, and sets no other. */
    private static function assertCleared(ResponseInterface $response, string $name = '__Host-clavia_session'): void
    {
        $cookies = $response->getHeader('Set-Cookie');
        self::assertCount(1, $cookies);
        self::assertTrue(str_starts_with($cookies[0], $name . '=;'), $cookies[0]);
        self::assertStringContainsString('; Max-Age=0;', $cookies[0]);
        self::assertStringContainsString('; Path=/;', $cookies[0]);
    }

    /** @return array<array-key, mixed> */
    private static function queryOf(string $url): array
    {
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);

        return $query;
    }

    /** @return list<array{method: string, url: string, headers: array<array-key, array<array-key, string>>, form: array<array-key, mixed>}> */
    private function revocations(): array
    {
        return $this->provider->requestsTo(FakeProvider::REVOKE);
    }

    /** @return list<array{level: mixed, message: string, context: array<array-key, mixed>}> */
    private function revocationFailures(): array
    {
        return array_values(array_filter(
            $this->logger->lines,
            static fn (array $line): bool => ($line['context']['endpoint'] ?? null) === 'revocation_endpoint',
        ));
    }

    public function testItEndsTheSessionGivesItsRefreshTokenBackAndEndsTheSessionAtTheIssuer(): void
    {
        [$cookie, $handle] = $this->signIn();
        $tokens = $this->stored($handle)?->tokens;
        self::assertNotNull($tokens);
        self::assertNotNull($tokens->refreshToken);

        $response = $this->signOut($cookie);

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $response->getStatusCode());
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertCleared($response);
        self::assertNull($this->stored($handle));
        self::assertSame([$tokens->refreshToken], $this->provider->revokedTokens);

        $location = $response->getHeaderLine('Location');
        self::assertSame(FakeProvider::END_SESSION, strtok($location, '?'));
        $query = self::queryOf($location);
        self::assertSame($tokens->idToken, $query['id_token_hint'] ?? null);
        self::assertSame(FakeProvider::CLIENT_ID, $query['client_id'] ?? null);
        self::assertSame(self::APP . '/', $query['post_logout_redirect_uri'] ?? null);
        self::assertMatchesRegularExpression('/^[\w-]{43}$/D', (string) ($query['state'] ?? ''));
        self::assertSame(['id_token_hint', 'client_id', 'post_logout_redirect_uri', 'state'], array_keys($query));
    }

    public function testEachSignOutHasAStateOfItsOwn(): void
    {
        $first = $this->signOut($this->signIn()[0])->getHeaderLine('Location');
        $second = $this->signOut($this->signIn()[0])->getHeaderLine('Location');

        self::assertArrayHasKey('state', self::queryOf($first));
        self::assertNotSame(self::queryOf($first)['state'], self::queryOf($second)['state'] ?? null);
    }

    public function testTheRefreshTokenIsRevokedWithTheSecretInTheHeader(): void
    {
        [$cookie, $handle] = $this->signIn();
        $refreshToken = (string) $this->stored($handle)?->tokens->refreshToken;

        $this->signOut($cookie);

        $revocation = $this->revocations()[0] ?? null;
        $basic = 'Basic '
            . base64_encode(urlencode(FakeProvider::CLIENT_ID) . ':' . urlencode(FakeProvider::CLIENT_SECRET));
        self::assertSame(RequestMethodInterface::METHOD_POST, $revocation['method'] ?? null);
        self::assertSame([$basic], $revocation['headers']['Authorization'] ?? null);
        self::assertSame(
            ['token' => $refreshToken, 'token_type_hint' => 'refresh_token'],
            $revocation['form'] ?? null,
        );
    }

    public function testTheRefreshTokenIsRevokedWithTheSecretInTheFormWhenRegisteredSo(): void
    {
        $this->configure(
            static fn (Settings $settings): Settings => $settings,
            ClientAuthentication::ClientSecretPost,
        );
        [$cookie, $handle] = $this->signIn();
        $refreshToken = (string) $this->stored($handle)?->tokens->refreshToken;

        $this->signOut($cookie);

        $revocation = $this->revocations()[0] ?? null;
        self::assertArrayNotHasKey('Authorization', $revocation['headers'] ?? []);
        self::assertSame([
            'client_id' => FakeProvider::CLIENT_ID,
            'client_secret' => FakeProvider::CLIENT_SECRET,
            'token' => $refreshToken,
            'token_type_hint' => 'refresh_token',
        ], $revocation['form'] ?? null);
        self::assertSame([$refreshToken], $this->provider->revokedTokens);
    }

    public function testTheSessionIsEndedBeforeItsRefreshTokenIsRevoked(): void
    {
        [$cookie, $handle] = $this->signIn();
        $storedAtRevocation = 'not asked';
        $this->provider->onRevocation = function () use ($handle, &$storedAtRevocation): void {
            $storedAtRevocation = $this->stored($handle);
        };

        $this->signOut($cookie);

        self::assertNull($storedAtRevocation);
    }

    public function testItSendsTheIssuerBackToTheSignedOutPath(): void
    {
        $this->configure(static fn (Settings $settings): Settings => $settings->withSignedOutPath('/goodbye'));

        $response = $this->signOut($this->signIn()[0]);

        self::assertSame(
            self::APP . '/goodbye',
            self::queryOf($response->getHeaderLine('Location'))['post_logout_redirect_uri'] ?? null,
        );
    }

    /** @return iterable<string, array{int}> */
    public static function failedRevocations(): iterable
    {
        yield 'unavailable' => [StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE];
        yield 'refused' => [StatusCodeInterface::STATUS_BAD_REQUEST];
        yield 'redirected' => [StatusCodeInterface::STATUS_FOUND];
    }

    #[DataProvider('failedRevocations')]
    public function testItSignsOutEvenWhenTheIssuerRefusesToTakeTheRefreshTokenBack(int $status): void
    {
        [$cookie, $handle] = $this->signIn();
        $this->provider->revocationStatus = $status;

        $response = $this->signOut($cookie);

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $response->getStatusCode());
        self::assertSame(FakeProvider::END_SESSION, strtok($response->getHeaderLine('Location'), '?'));
        self::assertNull($this->stored($handle));
        self::assertCleared($response);
        $failures = $this->revocationFailures();
        self::assertCount(1, $failures);
        self::assertSame($status, $failures[0]['context']['status'] ?? null);
    }

    public function testItSignsOutEvenWhenTheRevocationEndpointCannotBeReached(): void
    {
        [$cookie, $handle] = $this->signIn();
        $this->provider->down = [FakeProvider::REVOKE];

        $response = $this->signOut($cookie);

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $response->getStatusCode());
        self::assertSame(FakeProvider::END_SESSION, strtok($response->getHeaderLine('Location'), '?'));
        self::assertNull($this->stored($handle));
        self::assertCleared($response);
        self::assertSame('unreachable', $this->revocationFailures()[0]['context']['problem'] ?? null);
    }

    public function testASessionWithoutARefreshTokenRevokesNothing(): void
    {
        $this->provider->tokenAnswer = ['refresh_token' => null];
        [$cookie, $handle] = $this->signIn();
        self::assertNull($this->stored($handle)?->tokens->refreshToken);

        $response = $this->signOut($cookie);

        self::assertSame([], $this->revocations());
        self::assertSame(FakeProvider::END_SESSION, strtok($response->getHeaderLine('Location'), '?'));
        self::assertCleared($response);
    }

    public function testNothingIsRevokedWhenTheIssuerNamesNoRevocationEndpoint(): void
    {
        $this->provider->discovery = ['revocation_endpoint' => null];
        [$cookie, $handle] = $this->signIn();

        $response = $this->signOut($cookie);

        self::assertSame([], $this->revocations());
        self::assertNull($this->stored($handle));
        self::assertSame(FakeProvider::END_SESSION, strtok($response->getHeaderLine('Location'), '?'));
    }

    public function testItLandsOnTheSignedOutPathWhenTheIssuerNamesNoEndSessionEndpoint(): void
    {
        $this->configure(static fn (Settings $settings): Settings => $settings->withSignedOutPath('/bye'));
        $this->provider->discovery = ['end_session_endpoint' => null];
        [$cookie, $handle] = $this->signIn();

        $response = $this->signOut($cookie);

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $response->getStatusCode());
        self::assertSame(self::APP . '/bye', $response->getHeaderLine('Location'));
        self::assertNull($this->stored($handle));
        self::assertCount(1, $this->provider->revokedTokens);
        self::assertCleared($response);
    }

    public function testItLandsOnTheSignedOutPathWhenDiscoveryCannotBeRead(): void
    {
        [$cookie, $handle] = $this->signIn();
        $this->cache->clear();
        $this->provider->down = [FakeProvider::DISCOVERY];

        $response = $this->signOut($cookie);

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $response->getStatusCode());
        self::assertSame(self::APP . '/', $response->getHeaderLine('Location'));
        self::assertNull($this->stored($handle));
        self::assertSame([], $this->revocations());
        self::assertCleared($response);
    }

    /** @return iterable<string, array{string|null}> */
    public static function noSession(): iterable
    {
        yield 'no session cookie' => [null];
        yield 'another cookie alone' => ['theme=dark'];
        yield 'a cookie that is no handle' => ['__Host-clavia_session=not-a-handle'];
        yield 'a handle to no session' => ['__Host-clavia_session=' . str_repeat('A', 43)];
    }

    #[DataProvider('noSession')]
    public function testWithNoSessionItLandsOnTheSignedOutPathAndClearsTheCookie(?string $cookie): void
    {
        $this->configure(static fn (Settings $settings): Settings => $settings->withSignedOutPath('/bye'));

        $response = $this->signOut($cookie);

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $response->getStatusCode());
        self::assertSame(self::APP . '/bye', $response->getHeaderLine('Location'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertCleared($response);
        self::assertSame([], $this->revocations());
    }

    public function testASessionAlreadyEndedIsNoSession(): void
    {
        [$cookie] = $this->signIn();
        $this->signOut($cookie);

        $again = $this->signOut($cookie);

        self::assertSame(self::APP . '/', $again->getHeaderLine('Location'));
        self::assertCleared($again);
        self::assertCount(1, $this->revocations());
    }

    public function testOverHttpLocalhostItClearsTheCookieWithoutThePrefix(): void
    {
        $app = 'http://localhost:3000';
        $this->configure(
            static fn (Settings $settings): Settings => $settings,
            appUrl: $app,
            environment: Environment::Development,
        );
        [$cookie, $handle] = $this->signIn($app, 'clavia_session');

        $response = $this->signOut($cookie, $app, app: $app);

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $response->getStatusCode());
        self::assertSame(
            $app . '/',
            self::queryOf($response->getHeaderLine('Location'))['post_logout_redirect_uri'] ?? null,
        );
        self::assertNull($this->stored($handle));
        self::assertCleared($response, 'clavia_session');
        self::assertStringNotContainsString('Secure', $response->getHeaderLine('Set-Cookie'));
    }

    /** @return iterable<string, array{string|null}> */
    public static function foreignOrigins(): iterable
    {
        yield 'another site' => ['https://evil.example'];
        yield 'a subdomain' => ['https://evil.app.example.test'];
        yield 'the application on another port' => ['https://app.example.test:8443'];
        yield 'the application over http' => ['http://app.example.test'];
        yield 'the application with a path' => ['https://app.example.test/'];
        yield 'an opaque origin' => ['null'];
        yield 'an empty origin' => [''];
        yield 'no Origin' => [null];
    }

    #[DataProvider('foreignOrigins')]
    public function testItRefusesARequestFromAnotherOriginAndChangesNothing(?string $origin): void
    {
        [$cookie, $handle] = $this->signIn();

        $response = $this->signOut($cookie, $origin);

        self::assertSame(StatusCodeInterface::STATUS_FORBIDDEN, $response->getStatusCode());
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame([], $response->getHeader('Set-Cookie'));
        self::assertFalse($response->hasHeader('Location'));
        self::assertNotNull($this->stored($handle));
        self::assertSame([], $this->revocations());
    }

    public function testItRefusesTwoOriginsEvenWhenOneIsTheApplications(): void
    {
        [$cookie, $handle] = $this->signIn();
        $request = $this->factory
            ->createServerRequest(RequestMethodInterface::METHOD_POST, self::APP . '/auth/sign-out')
            ->withHeader('Cookie', $cookie)
            ->withHeader('Origin', [self::APP, 'https://evil.example']);

        self::assertSame(StatusCodeInterface::STATUS_FORBIDDEN, $this->routes->handle($request)->getStatusCode());
        self::assertNotNull($this->stored($handle));
    }

    /** @return iterable<string, array{string}> */
    public static function otherMethods(): iterable
    {
        yield 'GET' => [RequestMethodInterface::METHOD_GET];
        yield 'HEAD' => [RequestMethodInterface::METHOD_HEAD];
        yield 'PUT' => [RequestMethodInterface::METHOD_PUT];
        yield 'DELETE' => [RequestMethodInterface::METHOD_DELETE];
    }

    #[DataProvider('otherMethods')]
    public function testItIsNeverAGetAnImageTagOnAnySiteCouldFireOne(string $method): void
    {
        [$cookie, $handle] = $this->signIn();

        $response = $this->signOut($cookie, method: $method);

        self::assertSame(StatusCodeInterface::STATUS_METHOD_NOT_ALLOWED, $response->getStatusCode());
        self::assertSame(RequestMethodInterface::METHOD_POST, $response->getHeaderLine('Allow'));
        self::assertSame([], $response->getHeader('Set-Cookie'));
        self::assertNotNull($this->stored($handle));
        self::assertSame([], $this->revocations());
    }

    public function testTheOtherRoutesKeepTheirMethods(): void
    {
        $post = $this->routes->handle(
            $this->factory->createServerRequest(RequestMethodInterface::METHOD_POST, self::APP . '/auth/sign-in'),
        );

        self::assertSame(StatusCodeInterface::STATUS_METHOD_NOT_ALLOWED, $post->getStatusCode());
        self::assertSame(RequestMethodInterface::METHOD_GET, $post->getHeaderLine('Allow'));
        self::assertSame(
            StatusCodeInterface::STATUS_NOT_FOUND,
            $this->signOut(app: self::APP . '/auth')->getStatusCode(),
        );
    }

    public function testNoTokenOrSecretReachesALogLineOrAPage(): void
    {
        $seen = [];
        $this->provider->revocationStatus = StatusCodeInterface::STATUS_BAD_REQUEST;
        $seen[] = $this->signOut($this->signIn()[0])->getHeaderLine('Set-Cookie');
        $this->provider->down = [FakeProvider::REVOKE];
        $seen[] = $this->signOut($this->signIn()[0])->getHeaderLine('Set-Cookie');
        $refused = $this->signOut($this->signIn()[0], 'https://evil.example');
        $seen[] = (string) $refused->getBody();
        $seen[] = json_encode($refused->getHeaders(), JSON_THROW_ON_ERROR);

        self::assertCount(2, $this->revocationFailures());
        foreach ($this->logger->lines as $line) {
            $seen[] = $line['message'] . json_encode($line['context'], JSON_THROW_ON_ERROR);
        }
        foreach ($seen as $text) {
            foreach ($this->provider->secrets as $secret) {
                self::assertStringNotContainsString($secret, $text);
            }
        }
    }
}
