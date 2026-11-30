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
use Clavia\Sdk\Application\Person;
use Clavia\Sdk\Application\Routes;
use Clavia\Sdk\Application\Session;
use Clavia\Sdk\Application\SessionKeys;
use Clavia\Sdk\Application\Settings;
use Clavia\Sdk\Application\SignInRefusal;
use Clavia\Sdk\Application\SignInRefused;
use Clavia\Sdk\ClientAuthentication;
use Clavia\Sdk\Discovery;
use Clavia\Sdk\Environment;
use Clavia\Sdk\ErrorKind;
use Clavia\Sdk\InMemoryReplayCache;
use Clavia\Sdk\Internal\Base64Url;
use Clavia\Sdk\Internal\Sealing;
use Clavia\Sdk\Issuer;
use Clavia\Sdk\Test\Unit\Api\Tokens;
use Clavia\Sdk\Test\Unit\Fake\ArrayCache;
use Clavia\Sdk\Test\Unit\Fake\FakeClock;
use Clavia\Sdk\Test\Unit\Fake\RecordingLogger;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use InvalidArgumentException;
use Nyholm\Psr7\Factory\Psr17Factory;
use Override;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

use function array_keys;
use function base64_encode;
use function explode;
use function hash;
use function json_encode;
use function parse_str;
use function parse_url;
use function preg_match;
use function rawurlencode;
use function sort;
use function str_starts_with;
use function urlencode;
use function var_export;

use const JSON_THROW_ON_ERROR;
use const PHP_URL_QUERY;

/**
 * Sign-in and its callback against a fake provider (clavia's `docs/design/sdks.md` §5.1, §7), every refusal and
 * attack included, as `@clavia-auth/core`'s own tests do.
 */
final class SignInTest extends TestCase
{
    private const string APP = 'https://app.example.test';

    private FakeClock $clock;
    private FakeProvider $provider;
    private RecordingLogger $logger;
    private Psr17Factory $factory;
    private RecordingSessionStore $sessions;
    private InMemoryAttemptStore $attempts;
    private SessionKeys $keys;
    private Authentication $authentication;
    private Routes $routes;

    /** @var list<SignInRefused> */
    private array $refusals = [];

    #[Override]
    protected function setUp(): void
    {
        $this->clock = new FakeClock();
        $this->provider = new FakeProvider($this->clock->now()->getTimestamp());
        $this->logger = new RecordingLogger();
        $this->factory = new Psr17Factory();
        $this->sessions = new RecordingSessionStore($this->clock);
        $this->attempts = InMemoryAttemptStore::forDevelopment($this->clock);
        $this->keys = SessionKeys::fromKeys([SessionKeys::generate()]);
        $this->configure(static fn (Settings $settings): Settings => $settings);
    }

    /**
     * @param callable(Settings): Settings $settings
     * @param (callable(Person, array<string, mixed>): (array{data: mixed}|false|null))|null $onSignedIn
     */
    private function configure(
        callable $settings,
        ?callable $onSignedIn = null,
        bool $customPage = false,
        string $appUrl = self::APP,
        Environment $environment = Environment::Production,
        ClientAuthentication $clientAuthentication = ClientAuthentication::ClientSecretBasic,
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
                new ArrayCache(),
                $this->clock,
                $this->logger,
            ),
            $this->sessions,
            $this->attempts,
            InMemoryReplayCache::forDevelopment($this->clock),
            $this->factory,
            $this->factory,
            $onSignedIn,
            $customPage
                ? function (SignInRefused $refused): ResponseInterface {
                    $this->refusals[] = $refused;

                    return $this->factory->createResponse($refused->status())
                        ->withBody($this->factory->createStream('custom page'));
                }
                : null,
        );
        $this->routes = new Routes($this->authentication);
    }

    private function get(string $url, ?string $cookie = null): ServerRequestInterface
    {
        $request = $this->factory->createServerRequest(RequestMethodInterface::METHOD_GET, $url);

        return $cookie === null ? $request : $request->withHeader('Cookie', $cookie);
    }

    /** @return array{response: ResponseInterface, location: string, cookie: string} */
    private function start(?string $returnTo = null, string $app = self::APP): array
    {
        $query = $returnTo === null ? '' : '?return_to=' . rawurlencode($returnTo);
        $response = $this->routes->handle($this->get($app . '/auth/sign-in' . $query));
        $cookie = $response->getHeader('Set-Cookie')[0] ?? '';

        return [
            'response' => $response,
            'location' => $response->getHeaderLine('Location'),
            'cookie' => explode(';', $cookie)[0],
        ];
    }

    private function signIn(?string $returnTo = null, ?string $error = null, ?string $iss = null): ResponseInterface
    {
        $started = $this->start($returnTo);
        $callback = $this->provider->authorize($started['location'], $error, $iss);

        return $this->routes->handle($this->get($callback, $started['cookie'] . '; theme=dark'));
    }

    /** @return array<array-key, mixed> */
    private static function queryOf(string $url): array
    {
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);

        return $query;
    }

    private function sessionOf(ResponseInterface $response): ?Session
    {
        $cookies = $response->getHeader('Set-Cookie');
        if (preg_match('/^__Host-clavia_session=([\w-]{43});/', $cookies[1] ?? '', $match) !== 1) {
            return null;
        }
        $key = Handle::fromCookie($match[1])?->digest() ?? '';

        return Sealing::openSession($this->keys, $key, (string) $this->sessions->read($key));
    }

    private function assertRefused(ResponseInterface $response, int $status): void
    {
        self::assertSame($status, $response->getStatusCode());
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame([], $this->sessions->created);
        self::assertFalse($response->hasHeader('Location'));
    }

    // The sign-in.

    public function testItPushesTheRequestAndSendsTheBrowserWithClientIdAndRequestUriAlone(): void
    {
        $this->configure(
            static fn (Settings $settings): Settings => $settings->withAudience('https://reports.example.test'),
        );

        ['response' => $response, 'location' => $location] = $this->start('/reports?tab=2');

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $response->getStatusCode());
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertTrue(str_starts_with($location, FakeProvider::AUTHORIZE . '?'));
        $keys = array_keys(self::queryOf($location));
        sort($keys);
        self::assertSame(['client_id', 'request_uri'], $keys);
        $pushed = $this->provider->requestsTo(FakeProvider::PAR);
        self::assertCount(1, $pushed);
        $form = $pushed[0]['form'];
        self::assertSame('code', $form['response_type'] ?? null);
        self::assertSame(FakeProvider::CLIENT_ID, $form['client_id'] ?? null);
        self::assertSame(self::APP . '/auth/callback', $form['redirect_uri'] ?? null);
        self::assertSame('openid profile email', $form['scope'] ?? null);
        self::assertSame('S256', $form['code_challenge_method'] ?? null);
        self::assertSame('https://reports.example.test', $form['audience'] ?? null);
        self::assertMatchesRegularExpression('/^[\w-]{43}$/', (string) ($form['state'] ?? ''));
        self::assertMatchesRegularExpression('/^[\w-]{43}$/', (string) ($form['nonce'] ?? ''));
        self::assertMatchesRegularExpression('/^[\w-]{43}$/', (string) ($form['code_challenge'] ?? ''));
        self::assertArrayNotHasKey('code_verifier', $form);
        self::assertArrayNotHasKey('client_secret', $form);
    }

    public function testTheClientAuthenticatesWithItsSecretInTheHeaderEachPartFormEncoded(): void
    {
        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $this->signIn()->getStatusCode());

        $basic = 'Basic '
            . base64_encode(urlencode(FakeProvider::CLIENT_ID) . ':' . urlencode(FakeProvider::CLIENT_SECRET));
        foreach ([FakeProvider::PAR, FakeProvider::TOKEN] as $endpoint) {
            $request = $this->provider->requestsTo($endpoint)[0];
            self::assertSame([$basic], $request['headers']['Authorization'] ?? null);
            self::assertArrayNotHasKey('client_secret', $request['form']);
        }
        self::assertArrayNotHasKey('client_id', $this->provider->requestsTo(FakeProvider::TOKEN)[0]['form']);
    }

    public function testTheClientAuthenticatesWithItsSecretInTheFormWhenRegisteredSo(): void
    {
        $this->configure(
            static fn (Settings $settings): Settings => $settings,
            clientAuthentication: ClientAuthentication::ClientSecretPost,
        );

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $this->signIn()->getStatusCode());

        foreach ([FakeProvider::PAR, FakeProvider::TOKEN] as $endpoint) {
            $request = $this->provider->requestsTo($endpoint)[0];
            self::assertArrayNotHasKey('Authorization', $request['headers']);
            self::assertSame(FakeProvider::CLIENT_ID, $request['form']['client_id'] ?? null);
            self::assertSame(FakeProvider::CLIENT_SECRET, $request['form']['client_secret'] ?? null);
        }
    }

    public function testItPutsTheParametersInTheUrlWhenTheIssuerOffersNoPushedRequests(): void
    {
        $this->provider->par = false;

        $started = $this->start();
        $location = $started['location'];

        $query = self::queryOf($location);
        self::assertSame('S256', $query['code_challenge_method'] ?? null);
        self::assertSame(self::APP . '/auth/callback', $query['redirect_uri'] ?? null);
        self::assertSame('openid profile email', $query['scope'] ?? null);
        self::assertArrayNotHasKey('request_uri', $query);
        self::assertSame(0, $this->provider->sent(FakeProvider::PAR));
        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $this->routes->handle(
            $this->get($this->provider->authorize($location), $started['cookie']),
        )->getStatusCode());
    }

    public function testTheScopesAskedForAlwaysIncludeOpenid(): void
    {
        $this->configure(static fn (Settings $settings): Settings => $settings->withScopes(['read:reports']));

        $this->start();

        $form = $this->provider->requestsTo(FakeProvider::PAR)[0]['form'];
        self::assertSame('openid read:reports', $form['scope'] ?? null);
    }

    public function testItSetsTheAttemptCookieWithTheHostPrefix(): void
    {
        $cookies = $this->start()['response']->getHeader('Set-Cookie');

        self::assertCount(1, $cookies);
        self::assertMatchesRegularExpression(
            '/^__Host-clavia_tx=[\w-]{43}; Path=\/; Max-Age=600; HttpOnly; SameSite=Lax; Secure$/',
            $cookies[0],
        );
    }

    public function testItDropsThePrefixAndSecureOverHttpLocalhostInDevelopment(): void
    {
        $this->configure(
            static fn (Settings $settings): Settings => $settings,
            appUrl: 'http://localhost:3000',
            environment: Environment::Development,
        );

        $started = $this->start(app: 'http://localhost:3000');
        $cookies = $started['response']->getHeader('Set-Cookie');

        self::assertMatchesRegularExpression(
            '/^clavia_tx=[\w-]{43}; Path=\/; Max-Age=600; HttpOnly; SameSite=Lax$/',
            $cookies[0] ?? '',
        );
        $callback = $this->provider->authorize($started['location']);
        self::assertSame('http://localhost:3000/auth/callback', explode('?', $callback)[0]);
        $response = $this->routes->handle($this->get($callback, $started['cookie']));
        self::assertSame('http://localhost:3000/', $response->getHeaderLine('Location'));
        $set = $response->getHeader('Set-Cookie');
        self::assertSame('clavia_tx=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax', $set[0] ?? '');
        self::assertMatchesRegularExpression(
            '/^clavia_session=[\w-]{43}; Path=\/; Max-Age=604800; HttpOnly; SameSite=Lax$/',
            $set[1] ?? '',
        );
    }

    /** @return iterable<string, array{string}> */
    public static function foreignReturnPaths(): iterable
    {
        yield 'another site' => ['https://evil.example'];
        yield 'a protocol-relative URL' => ['//evil.example'];
        yield 'a backslash' => ['/\\evil.example'];
        yield 'a control character' => ["/a\nb"];
        yield 'a relative path' => ['reports'];
        yield 'nothing' => [''];
    }

    #[DataProvider('foreignReturnPaths')]
    public function testItRefusesAReturnPathThatIsNotLocalAndStartsNothing(string $returnTo): void
    {
        $response = $this->start($returnTo)['response'];

        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $response->getStatusCode());
        self::assertFalse($response->hasHeader('Location'));
        self::assertSame([], $response->getHeader('Set-Cookie'));
        self::assertSame([], $this->provider->requests);
    }

    public function testItIsRefusedWhenDiscoveryNamesAnotherIssuer(): void
    {
        $this->provider->discovery = ['issuer' => 'https://evil.example'];

        $response = $this->start()['response'];

        $this->assertRefused($response, StatusCodeInterface::STATUS_BAD_GATEWAY);
        self::assertSame('Sign-in failed.', (string) $response->getBody());
        self::assertSame([], $response->getHeader('Set-Cookie'));
    }

    public function testItIsRefusedWhenDiscoveryNamesAnHttpEndpoint(): void
    {
        $this->provider->discovery = ['pushed_authorization_request_endpoint' => 'http://auth.example.test/oauth2/par'];

        $this->assertRefused($this->start()['response'], StatusCodeInterface::STATUS_BAD_GATEWAY);
        self::assertSame(0, $this->provider->sent('http://auth.example.test/oauth2/par'));
    }

    public function testItIsRefusedWhenThePushedRequestIsNotCreated(): void
    {
        $this->provider->parStatus = StatusCodeInterface::STATUS_OK;

        $this->assertRefused($this->start()['response'], StatusCodeInterface::STATUS_BAD_GATEWAY);
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function badPushedAnswers(): iterable
    {
        yield 'no request_uri' => [['request_uri' => null]];
        yield 'an empty request_uri' => [['request_uri' => '']];
        yield 'no expires_in' => [['expires_in' => null]];
        yield 'an expires_in of 0' => [['expires_in' => 0]];
    }

    /** @param array<string, mixed> $answer */
    #[DataProvider('badPushedAnswers')]
    public function testItIsRefusedWhenThePushedRequestsAnswerDoesNotCheckOut(array $answer): void
    {
        $this->provider->parAnswer = $answer;

        $response = $this->start()['response'];

        $this->assertRefused($response, StatusCodeInterface::STATUS_BAD_GATEWAY);
        self::assertSame([], $response->getHeader('Set-Cookie'));
    }

    public function testItIsUnreachableWhenTheIssuerDoesNotAnswer(): void
    {
        $this->provider->down = [FakeProvider::DISCOVERY];

        $response = $this->start()['response'];

        $this->assertRefused($response, StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE);
        self::assertSame('Sign-in failed.', (string) $response->getBody());
    }

    // The callback.

    public function testItMakesASessionBehindANewHandleAndSendsTheBrowserWhereItAskedToGo(): void
    {
        // The cookie lasts the absolute lifetime; the store keeps the session for its idle lifetime, which each use
        // pushes further.
        $this->configure(
            static fn (Settings $settings): Settings => $settings
                ->withAbsoluteLifetime(86_400)
                ->withIdleLifetime(3_600),
        );
        $now = $this->clock->now()->getTimestamp();

        $response = $this->signIn('/reports?tab=2');

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $response->getStatusCode());
        self::assertSame(self::APP . '/reports?tab=2', $response->getHeaderLine('Location'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        [$clear, $cookie] = $response->getHeader('Set-Cookie') + ['', ''];
        self::assertSame('__Host-clavia_tx=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure', $clear);
        self::assertMatchesRegularExpression(
            '/^__Host-clavia_session=([\w-]{43}); Path=\/; Max-Age=86400; HttpOnly; SameSite=Lax; Secure$/',
            $cookie,
        );
        preg_match('/=([\w-]{43});/', $cookie, $match);
        $key = Handle::fromCookie($match[1] ?? null)?->digest();
        self::assertNotNull($key);
        self::assertSame(
            [['key' => $key, 'ttl' => 3_600, 'sid' => 'sid_fake', 'sub' => 'usr_fake']],
            $this->sessions->created,
        );

        $session = $this->sessionOf($response);
        self::assertNotNull($session);
        self::assertSame('usr_fake', $session->person->sub);
        self::assertSame('Ada Lovelace', $session->person->name);
        self::assertSame('ada@example.test', $session->person->email);
        self::assertTrue($session->person->emailVerified);
        self::assertNull($session->person->picture);
        self::assertSame('sid_fake', $session->sid);
        self::assertSame(['openid', 'profile', 'email'], $session->tokens->scopes);
        self::assertSame($now + 300, $session->tokens->accessTokenExpiresAt);
        self::assertStringStartsWith('rt_', (string) $session->tokens->refreshToken);
        self::assertStringStartsWith('at_', $session->tokens->accessToken);
        self::assertSame($now, $session->createdAt);
        self::assertSame($now + 86_400, $session->expiresAt);
        self::assertNull($session->data);
    }

    public function testItLandsOnTheRootWithoutAReturnPath(): void
    {
        self::assertSame(self::APP . '/', $this->signIn()->getHeaderLine('Location'));
    }

    public function testASessionWithoutSidIsIndexedBySubAlone(): void
    {
        $this->provider->sid = null;

        $this->signIn();

        self::assertCount(1, $this->sessions->created);
        self::assertNull($this->sessions->created[0]['sid']);
        self::assertSame('usr_fake', $this->sessions->created[0]['sub'] ?? null);
    }

    public function testItKeepsWhatOnSignedInGivesAsTheSessionsDataAndTellsItWhoSignedIn(): void
    {
        /** @var list<array{Person, array<string, mixed>}> $calls */
        $calls = [];
        $this->configure(
            static fn (Settings $settings): Settings => $settings,
            static function (Person $person, array $claims) use (&$calls): array {
                $calls[] = [$person, $claims];

                return ['data' => ['plan' => 'pro']];
            },
        );

        $response = $this->signIn();

        self::assertCount(1, $calls);
        self::assertSame('usr_fake', $calls[0][0]->sub);
        self::assertSame('ada@example.test', $calls[0][0]->email);
        self::assertSame(FakeProvider::ISSUER, $calls[0][1]['iss'] ?? null);
        self::assertSame('sid_fake', $calls[0][1]['sid'] ?? null);
        self::assertSame(['plan' => 'pro'], $this->sessionOf($response)?->data);
    }

    public function testItIsAccessDeniedWhenOnSignedInRefuses(): void
    {
        $this->configure(static fn (Settings $settings): Settings => $settings, static fn (): bool => false);

        $response = $this->signIn();

        $this->assertRefused($response, StatusCodeInterface::STATUS_FORBIDDEN);
        self::assertSame('Sign-in failed.', (string) $response->getBody());
    }

    public function testItIsUnknownAttemptWithoutTheAttemptCookie(): void
    {
        $started = $this->start();
        $callback = $this->provider->authorize($started['location']);

        $response = $this->routes->handle($this->get($callback));

        $this->assertRefused($response, StatusCodeInterface::STATUS_BAD_REQUEST);
        self::assertSame(0, $this->provider->sent(FakeProvider::TOKEN));
        self::assertSame(
            ['__Host-clavia_tx=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure'],
            $response->getHeader('Set-Cookie'),
        );
    }

    public function testItIsUnknownAttemptInAnotherBrowserWhoseCookieNamesAnotherAttempt(): void
    {
        $mine = $this->start();
        $theirs = $this->start();
        $callback = $this->provider->authorize($mine['location']);

        $response = $this->routes->handle($this->get($callback, $theirs['cookie']));

        $this->assertRefused($response, StatusCodeInterface::STATUS_BAD_REQUEST);
        self::assertSame(0, $this->provider->sent(FakeProvider::TOKEN));
        self::assertStringStartsWith('__Host-clavia_tx=; ', $response->getHeader('Set-Cookie')[0] ?? '');
    }

    public function testItIsUnknownAttemptWhenTheStateIsNotTheCookies(): void
    {
        $started = $this->start();
        $callback = $this->provider->authorize($started['location'], state: 'another-state');

        $this->assertRefused(
            $this->routes->handle($this->get($callback, $started['cookie'])),
            StatusCodeInterface::STATUS_BAD_REQUEST,
        );
        self::assertSame(0, $this->provider->sent(FakeProvider::TOKEN));
    }

    public function testItIsUnknownAttemptWhenTheCookieMatchesAStateNeverStarted(): void
    {
        $started = $this->start();
        $callback = $this->provider->authorize($started['location'], state: 'forged');

        $this->assertRefused(
            $this->routes->handle($this->get($callback, '__Host-clavia_tx=forged')),
            StatusCodeInterface::STATUS_BAD_REQUEST,
        );
        self::assertSame(0, $this->provider->sent(FakeProvider::TOKEN));
    }

    public function testItIsUnknownAttemptWhenTheCallbackIsSentAgain(): void
    {
        $started = $this->start();
        $callback = $this->provider->authorize($started['location']);

        self::assertSame(
            StatusCodeInterface::STATUS_SEE_OTHER,
            $this->routes->handle($this->get($callback, $started['cookie']))->getStatusCode(),
        );
        $replayed = $this->routes->handle($this->get($callback, $started['cookie']));

        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $replayed->getStatusCode());
        self::assertSame(1, $this->provider->sent(FakeProvider::TOKEN));
        self::assertCount(1, $this->sessions->created);
    }

    public function testItIsUnknownAttemptPastTheAttemptsTenMinutes(): void
    {
        $started = $this->start();
        $callback = $this->provider->authorize($started['location']);
        $this->clock->advance(601);

        $this->assertRefused(
            $this->routes->handle($this->get($callback, $started['cookie'])),
            StatusCodeInterface::STATUS_BAD_REQUEST,
        );
        self::assertSame(0, $this->provider->sent(FakeProvider::TOKEN));
    }

    public function testItIsAccessDeniedWhenThePersonRefusesAndShowsNothingTheIssuerSaid(): void
    {
        $response = $this->signIn(error: 'access_denied');

        $this->assertRefused($response, StatusCodeInterface::STATUS_FORBIDDEN);
        self::assertSame('Sign-in failed.', (string) $response->getBody());
        self::assertSame('text/plain; charset=utf-8', $response->getHeaderLine('Content-Type'));
        self::assertStringStartsWith(
            '__Host-clavia_tx=; Path=/; Max-Age=0;',
            $response->getHeader('Set-Cookie')[0] ?? '',
        );
        self::assertSame(0, $this->provider->sent(FakeProvider::TOKEN));
    }

    public function testAnyOtherErrorIsProviderErrorKeepingItsCodeButNotItsDescription(): void
    {
        $this->configure(static fn (Settings $settings): Settings => $settings, customPage: true);

        $response = $this->signIn(error: 'server_error');

        $this->assertRefused($response, StatusCodeInterface::STATUS_BAD_GATEWAY);
        self::assertSame('custom page', (string) $response->getBody());
        self::assertStringStartsWith('__Host-clavia_tx=; ', $response->getHeader('Set-Cookie')[0] ?? '');
        self::assertCount(1, $this->refusals);
        $refused = $this->refusals[0];
        self::assertSame(SignInRefusal::ProviderError, $refused->reason);
        self::assertSame('server_error', $refused->errorCode);
        self::assertSame(ErrorKind::SignInRefused, $refused->kind());
        self::assertStringNotContainsString(FakeProvider::DESCRIPTION, $refused->getMessage());
        $line = $this->logger->lines[0] ?? null;
        self::assertSame(
            ['kind' => 'SignInRefused', 'reason' => 'provider_error', 'code' => 'server_error'],
            $line['context'] ?? null,
        );
    }

    public function testAnErrorCodeThatIsNoneIsNotKept(): void
    {
        $this->configure(static fn (Settings $settings): Settings => $settings, customPage: true);

        $this->signIn(error: "<script>\n");

        self::assertCount(1, $this->refusals);
        self::assertSame(SignInRefusal::ProviderError, $this->refusals[0]->reason);
        self::assertNull($this->refusals[0]->errorCode);
    }

    public function testItIsRefusedWhenTheResponsesIssNamesAnotherIssuer(): void
    {
        $response = $this->signIn(iss: 'https://evil.example');

        $this->assertRefused($response, StatusCodeInterface::STATUS_BAD_GATEWAY);
        self::assertSame(0, $this->provider->sent(FakeProvider::TOKEN));
    }

    public function testAnAccessDeniedFromAnotherIssuerIsAProviderError(): void
    {
        $this->assertRefused(
            $this->signIn(error: 'access_denied', iss: 'https://evil.example'),
            StatusCodeInterface::STATUS_BAD_GATEWAY,
        );
    }

    public function testItIsRefusedWhenTheResponseCarriesNoIssThoughTheIssuerAdvertisesIt(): void
    {
        $started = $this->start();
        $this->provider->issParameter = false;
        $this->provider->discovery = ['authorization_response_iss_parameter_supported' => true];
        $callback = $this->provider->authorize($started['location']);

        $this->assertRefused(
            $this->routes->handle($this->get($callback, $started['cookie'])),
            StatusCodeInterface::STATUS_BAD_GATEWAY,
        );
        self::assertSame(0, $this->provider->sent(FakeProvider::TOKEN));
    }

    public function testAResponseWithoutIssIsTakenFromAnIssuerThatDoesNotAdvertiseIt(): void
    {
        $this->provider->issParameter = false;

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $this->signIn()->getStatusCode());
    }

    public function testAParameterSentTwiceIsRefused(): void
    {
        $started = $this->start();
        $callback = $this->provider->authorize($started['location']);

        $this->assertRefused(
            $this->routes->handle($this->get($callback . '&code=another', $started['cookie'])),
            StatusCodeInterface::STATUS_BAD_GATEWAY,
        );
        self::assertSame(0, $this->provider->sent(FakeProvider::TOKEN));
    }

    /** @return iterable<string, array{string}> */
    public static function otherFlows(): iterable
    {
        yield 'an ID token (hybrid)' => ['id_token'];
        yield 'an access token (implicit)' => ['token'];
    }

    #[DataProvider('otherFlows')]
    public function testACallbackOfAnotherFlowIsRefusedAndRedeemsNothing(string $parameter): void
    {
        $started = $this->start();
        $callback = $this->provider->authorize($started['location']) . '&' . $parameter . '=eyJ';

        $this->assertRefused(
            $this->routes->handle($this->get($callback, $started['cookie'])),
            StatusCodeInterface::STATUS_BAD_GATEWAY,
        );
        self::assertSame(0, $this->provider->sent(FakeProvider::TOKEN));
    }

    /** @return iterable<string, array{array{claims?: array<string, mixed>, header?: array<string, mixed>, signedWith?: string}}> */
    public static function tamperedIdTokens(): iterable
    {
        $now = (new FakeClock())->now()->getTimestamp();

        yield 'a nonce from another attempt' => [['claims' => ['nonce' => 'another']]];
        yield 'no nonce' => [['claims' => ['nonce' => null]]];
        yield 'another issuer' => [['claims' => ['iss' => 'https://evil.example']]];
        yield 'another audience' => [['claims' => ['aud' => 'another-app']]];
        yield 'several audiences and another azp' => [['claims' => ['aud' => ['app', 'other'], 'azp' => 'other']]];
        yield 'several audiences and no azp' => [['claims' => ['aud' => ['app', 'other']]]];
        yield 'an azp not the client' => [['claims' => ['azp' => 'other']]];
        yield 'an expired token' => [['claims' => ['exp' => $now - 31]]];
        yield 'no exp' => [['claims' => ['exp' => null]]];
        yield 'an iat to come' => [['claims' => ['iat' => $now + 31]]];
        yield 'no iat' => [['claims' => ['iat' => null]]];
        yield 'an nbf to come' => [['claims' => ['nbf' => $now + 31]]];
        yield 'no sub' => [['claims' => ['sub' => null]]];
        yield 'no signature (alg: none)' => [['signedWith' => 'none']];
        yield 'a key the issuer never published' => [['signedWith' => 'foreign']];
        yield 'a kid the issuer never published' => [['header' => ['kid' => 'another-key']]];
        yield 'a header naming another algorithm than the key\'s' => [['signedWith' => 'pss']];
        yield 'an HMAC algorithm' => [['signedWith' => 'hmac']];
        yield 'an algorithm the issuer\'s keys are for, but not the client\'s (its EC key, ES256)' => [
            ['signedWith' => 'ec'],
        ];
        yield 'the type of an access token' => [['header' => ['typ' => 'at+jwt']]];
        yield 'the type of a logout token' => [['header' => ['typ' => 'logout+jwt']]];
    }

    /** @param array{claims?: array<string, mixed>, header?: array<string, mixed>, signedWith?: string} $tampering */
    #[DataProvider('tamperedIdTokens')]
    public function testItRefusesATamperedIdTokenAndMakesNoSession(array $tampering): void
    {
        $this->provider->idToken = $tampering;

        $response = $this->signIn();

        $this->assertRefused($response, StatusCodeInterface::STATUS_BAD_GATEWAY);
        self::assertSame(0, $this->provider->sent(FakeProvider::USERINFO));
    }

    /** @return iterable<string, array{array{claims?: array<string, mixed>, header?: array<string, mixed>, signedWith?: string}}> */
    public static function acceptedIdTokens(): iterable
    {
        $now = (new FakeClock())->now()->getTimestamp();

        yield 'no typ' => [['header' => ['typ' => null]]];
        yield 'typ application/jwt' => [['header' => ['typ' => 'application/jwt']]];
        yield 'several audiences, azp the client' => [['claims' => ['aud' => ['app', 'other'], 'azp' => 'app']]];
        yield 'one audience in a list' => [['claims' => ['aud' => ['app']]]];
        yield 'an exp within the leeway' => [['claims' => ['exp' => $now - 29]]];
        yield 'an iat within the leeway' => [['claims' => ['iat' => $now + 29]]];
        yield 'an RS256 key, when discovery lists no algorithm' => [['signedWith' => 'rsa']];
    }

    /** @param array{claims?: array<string, mixed>, header?: array<string, mixed>, signedWith?: string} $tampering */
    #[DataProvider('acceptedIdTokens')]
    public function testItTakesAnIdTokenOpenIdConnectAllows(array $tampering): void
    {
        if (($tampering['signedWith'] ?? null) === 'rsa') {
            $this->provider->discovery = ['id_token_signing_alg_values_supported' => null];
        }
        $this->provider->idToken = $tampering;

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $this->signIn()->getStatusCode());
    }

    public function testAnIdTokenNamingNoKeyIsVerifiedByTheIssuersOnlyKey(): void
    {
        // OpenID Connect Core §10.1: a kid is required only of a set holding several keys.
        $this->provider->jwks = ['keys' => [Tokens::keys()->rsa->toPublic()->all()]];
        $this->provider->idToken = ['header' => ['kid' => null]];

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $this->signIn()->getStatusCode());
    }

    public function testAnIdTokenNamingNoKeyIsVerifiedByTheOnlyKeyForItsAlgorithm(): void
    {
        // The issuer publishes an EC key and an RSA key: only one is for RS256.
        $this->provider->idToken = ['header' => ['kid' => null]];

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $this->signIn()->getStatusCode());
    }

    public function testAnIdTokenNamingNoKeyIsRefusedWhenSeveralKeysAreForItsAlgorithm(): void
    {
        $rsa = Tokens::keys()->rsa->toPublic()->all();
        $this->provider->jwks = ['keys' => [$rsa, ['kid' => 'rsa-2'] + $rsa]];
        $this->provider->idToken = ['header' => ['kid' => null]];

        $this->assertRefused($this->signIn(), StatusCodeInterface::STATUS_BAD_GATEWAY);
        self::assertSame(0, $this->provider->sent(FakeProvider::USERINFO));
    }

    public function testAnIdTokenNamingNoKeyIsHeldToTheOnlyKeysAlgorithm(): void
    {
        // The only key is the RSA one, for RS256; a PS256 signature by it names no key and is still refused.
        $this->provider->discovery = ['id_token_signing_alg_values_supported' => null];
        $this->provider->jwks = ['keys' => [Tokens::keys()->rsa->toPublic()->all()]];
        $this->provider->idToken = ['header' => ['kid' => null], 'signedWith' => 'pss'];

        $this->assertRefused($this->signIn(), StatusCodeInterface::STATUS_BAD_GATEWAY);
    }

    // The client's registered algorithm (#55): OpenID Connect Core §3.1.3.7 step 7.

    public function testAnIdTokenInTheAlgorithmTheClientIsRegisteredWithIsTaken(): void
    {
        $this->configure(static fn (Settings $settings): Settings => $settings->withIdTokenSigningAlgorithm('ES256'));
        $this->provider->idToken = ['signedWith' => 'ec'];

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $this->signIn()->getStatusCode());
    }

    public function testAnIdTokenInTheDefaultAlgorithmIsRefusedOnceTheClientIsRegisteredWithAnother(): void
    {
        $this->configure(static fn (Settings $settings): Settings => $settings->withIdTokenSigningAlgorithm('ES256'));

        $this->assertRefused($this->signIn(), StatusCodeInterface::STATUS_BAD_GATEWAY);
        self::assertSame(0, $this->provider->sent(FakeProvider::USERINFO));
    }

    public function testASignInDoesNotBeginWhenDiscoveryDoesNotAdvertiseTheClientsAlgorithm(): void
    {
        $this->provider->discovery = ['id_token_signing_alg_values_supported' => ['ES256']];

        $response = $this->routes->handle($this->get(self::APP . '/auth/sign-in'));

        $this->assertRefused($response, StatusCodeInterface::STATUS_BAD_GATEWAY);
        self::assertSame(0, $this->provider->sent(FakeProvider::PAR));
        $warned = array_filter(
            $this->logger->lines,
            static fn (array $line): bool => str_contains($line['message'], 'does not advertise the ID token signing'),
        );
        self::assertCount(1, $warned);
    }

    public function testItRefusesUserinfoAboutSomeoneElse(): void
    {
        $this->provider->userinfo = ['sub' => 'usr_other'];

        $this->assertRefused($this->signIn(), StatusCodeInterface::STATUS_BAD_GATEWAY);
    }

    public function testItRefusesUserinfoThatNamesNobody(): void
    {
        $this->provider->userinfo = ['sub' => null];

        $this->assertRefused($this->signIn(), StatusCodeInterface::STATUS_BAD_GATEWAY);
    }

    public function testItAsksUserinfoWithTheAccessTokenAsBearer(): void
    {
        $this->signIn();

        $request = $this->provider->requestsTo(FakeProvider::USERINFO)[0];
        self::assertMatchesRegularExpression('/^Bearer at_\w+$/', $request['headers']['Authorization'][0] ?? '');
    }

    public function testTheCodeIsRedeemedWithTheVerifierOfItsChallenge(): void
    {
        $this->signIn();

        $form = $this->provider->requestsTo(FakeProvider::TOKEN)[0]['form'];
        $pushed = $this->provider->requestsTo(FakeProvider::PAR)[0]['form'];
        self::assertSame('authorization_code', $form['grant_type'] ?? null);
        self::assertSame(self::APP . '/auth/callback', $form['redirect_uri'] ?? null);
        self::assertSame(
            $pushed['code_challenge'] ?? null,
            Base64Url::encode(hash('sha256', (string) ($form['code_verifier'] ?? ''), true)),
        );
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function badTokenAnswers(): iterable
    {
        yield 'no access token' => [['access_token' => null]];
        yield 'another token type' => [['token_type' => 'DPoP']];
        yield 'no ID token' => [['id_token' => null]];
        yield 'an expires_in that is no number' => [['expires_in' => 'soon']];
        yield 'an empty refresh token' => [['refresh_token' => '']];
    }

    /** @param array<string, mixed> $answer */
    #[DataProvider('badTokenAnswers')]
    public function testItRefusesATokenAnswerThatDoesNotCheckOut(array $answer): void
    {
        $this->provider->tokenAnswer = $answer;

        $this->assertRefused($this->signIn(), StatusCodeInterface::STATUS_BAD_GATEWAY);
    }

    public function testItIsProviderErrorWhenTheTokenEndpointRefusesTheCode(): void
    {
        $this->provider->tokenError = ['error' => 'invalid_grant', 'status' => StatusCodeInterface::STATUS_BAD_REQUEST];

        $this->assertRefused($this->signIn(), StatusCodeInterface::STATUS_BAD_GATEWAY);
    }

    public function testItIsUnreachableWhenTheTokenEndpointDoesNotAnswer(): void
    {
        $this->provider->down = [FakeProvider::TOKEN];

        $this->assertRefused($this->signIn(), StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE);
    }

    public function testNoTokenCodeOrSecretReachesALogLineAMessageOrAPage(): void
    {
        $this->configure(static fn (Settings $settings): Settings => $settings, customPage: true);
        $seen = [];
        $this->signIn();
        $seen[] = (string) $this->signIn(error: 'server_error')->getBody();
        $this->provider->idToken = ['claims' => ['nonce' => 'another']];
        $seen[] = (string) $this->signIn()->getBody();
        $this->provider->userinfo = ['sub' => 'usr_other'];
        $seen[] = (string) $this->signIn()->getBody();
        $this->provider->down = [FakeProvider::USERINFO];
        $seen[] = (string) $this->signIn()->getBody();

        self::assertNotSame([], $this->logger->lines);
        foreach ($this->logger->lines as $line) {
            $seen[] = $line['message'] . json_encode($line['context'], JSON_THROW_ON_ERROR);
        }
        foreach ($this->refusals as $refused) {
            for ($error = $refused; $error !== null; $error = $error->getPrevious()) {
                $seen[] = $error->getMessage();
            }
        }
        $seen[] = var_export($this->authentication->settings()->__debugInfo(), true);
        foreach ($seen as $text) {
            foreach ($this->provider->secrets as $secret) {
                self::assertStringNotContainsString($secret, $text);
            }
        }
    }

    // The routes.

    public function testItAnswers404OutsideItsRoutesAnd405ForAnotherMethod(): void
    {
        foreach (['/auth/elsewhere', '/reports', '/auth', '/auth/', '/auth/sign-in/more', '/authsign-in'] as $path) {
            self::assertSame(
                StatusCodeInterface::STATUS_NOT_FOUND,
                $this->routes->handle($this->get(self::APP . $path))->getStatusCode(),
                $path,
            );
        }
        $post = $this->routes->handle(
            $this->factory->createServerRequest(RequestMethodInterface::METHOD_POST, self::APP . '/auth/sign-in'),
        );
        self::assertSame(StatusCodeInterface::STATUS_METHOD_NOT_ALLOWED, $post->getStatusCode());
        self::assertSame('GET', $post->getHeaderLine('Allow'));
        self::assertSame([], $this->provider->requests);
    }

    public function testItServesItsRoutesUnderTheBaseItIsGiven(): void
    {
        $this->configure(static fn (Settings $settings): Settings => $settings->withBase('/account/'));

        self::assertSame(
            StatusCodeInterface::STATUS_SEE_OTHER,
            $this->routes->handle($this->get(self::APP . '/account/sign-in'))->getStatusCode(),
        );
        self::assertSame(
            StatusCodeInterface::STATUS_NOT_FOUND,
            $this->routes->handle($this->get(self::APP . '/auth/sign-in'))->getStatusCode(),
        );
        self::assertSame(
            self::APP . '/account/callback',
            $this->provider->requestsTo(FakeProvider::PAR)[0]['form']['redirect_uri'] ?? null,
        );
    }

    public function testItRefusesADiscoveryForAnotherIssuer(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new Authentication(
            Settings::of(
                Issuer::fromUrl('https://other.example.test'),
                FakeProvider::CLIENT_ID,
                FakeProvider::CLIENT_SECRET,
                self::APP,
                $this->keys,
            ),
            new Discovery(Issuer::fromUrl(FakeProvider::ISSUER), $this->provider, $this->factory, $this->factory),
            $this->sessions,
            $this->attempts,
            InMemoryReplayCache::forDevelopment($this->clock),
            $this->factory,
            $this->factory,
        );
    }
}
