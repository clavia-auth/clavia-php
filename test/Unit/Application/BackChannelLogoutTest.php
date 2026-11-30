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
use Clavia\Sdk\Application\InMemoryAttemptStore;
use Clavia\Sdk\Application\Routes;
use Clavia\Sdk\Application\SessionKeys;
use Clavia\Sdk\Application\Settings;
use Clavia\Sdk\Discovery;
use Clavia\Sdk\InMemoryReplayCache;
use Clavia\Sdk\Issuer;
use Clavia\Sdk\KeySet;
use Clavia\Sdk\Test\Unit\Api\Tokens;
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

use function explode;
use function http_build_query;
use function json_encode;
use function str_contains;

use const JSON_THROW_ON_ERROR;

/**
 * Back-channel logout against a fake provider (clavia's `docs/design/sdks.md` §5.4, §7; OpenID Connect Back-Channel
 * Logout 1.0 §2.6, §2.8): the sessions it ends, and every refusal of a logout token, each ending nothing. The ports
 * of `@clavia-auth/core`'s `test/sign-in/back-channel-logout.test.ts`.
 */
final class BackChannelLogoutTest extends TestCase
{
    private const string APP = 'https://app.example.test';
    private const string ROUTE = self::APP . '/auth/backchannel-logout';
    private const string EVENT = 'http://schemas.openid.net/event/backchannel-logout';

    private FakeClock $clock;
    private FakeProvider $provider;
    private RecordingLogger $logger;
    private Psr17Factory $factory;
    private RecordingSessionStore $sessions;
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
        $issuer = Issuer::fromUrl(FakeProvider::ISSUER);
        $this->authentication = new Authentication(
            Settings::of(
                $issuer,
                FakeProvider::CLIENT_ID,
                FakeProvider::CLIENT_SECRET,
                self::APP,
                SessionKeys::fromKeys([SessionKeys::generate()]),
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
        );
        $this->routes = new Routes($this->authentication);
    }

    private function get(string $url, ?string $cookie = null): ServerRequestInterface
    {
        $request = $this->factory->createServerRequest(RequestMethodInterface::METHOD_GET, $url);

        return $cookie === null ? $request : $request->withHeader('Cookie', $cookie);
    }

    /** Signs in as the provider's person and session, and gives the request the browser then sends. */
    private function signIn(): ServerRequestInterface
    {
        $started = $this->routes->handle($this->get(self::APP . '/auth/sign-in'));
        $attemptCookie = explode(';', $started->getHeader('Set-Cookie')[0] ?? '')[0];
        $callback = $this->provider->authorize($started->getHeaderLine('Location'));
        $done = $this->routes->handle($this->get($callback, $attemptCookie));
        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $done->getStatusCode());

        return $this->get(self::APP . '/reports', explode(';', $done->getHeader('Set-Cookie')[1] ?? '')[0]);
    }

    /** What the issuer posts. */
    private function post(string $body, string $contentType = 'application/x-www-form-urlencoded'): ResponseInterface
    {
        return $this->routes->handle(
            $this->factory->createServerRequest(RequestMethodInterface::METHOD_POST, self::ROUTE)
                ->withHeader('Content-Type', $contentType)
                ->withBody($this->factory->createStream($body)),
        );
    }

    /**
     * @param array<string, mixed> $claims
     * @param array<string, mixed> $header
     */
    private function logout(array $claims = [], array $header = [], string $signedWith = 'issuer'): ResponseInterface
    {
        return $this->post(http_build_query([
            'logout_token' => $this->provider->logoutToken($claims, $header, $signedWith),
        ]));
    }

    private function signedIn(ServerRequestInterface $request): bool
    {
        return $this->authentication->session($request) !== null;
    }

    private function assertInvalidRequest(ResponseInterface $response): void
    {
        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $response->getStatusCode());
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame('application/json', $response->getHeaderLine('Content-Type'));
        self::assertSame('{"error":"invalid_request"}', (string) $response->getBody());
    }

    /** The reason the last refusal was logged with. */
    private function loggedReason(): mixed
    {
        $reason = null;
        foreach ($this->logger->lines as $line) {
            if (str_contains($line['message'], 'back-channel logout was refused')) {
                /** @var mixed $reason */
                $reason = $line['context']['reason'] ?? null;
            }
        }

        return $reason;
    }

    /** The reason \$response's refusal was logged with. */
    private function loggedReasonOf(ResponseInterface $response): mixed
    {
        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $response->getStatusCode());

        return $this->loggedReason();
    }

    // The sessions it ends.

    public function testItEndsEverySessionOfTheTokensSidAndAnswers200NotToBeCached(): void
    {
        $first = $this->signIn();
        $second = $this->signIn();

        $response = $this->logout();

        self::assertSame(StatusCodeInterface::STATUS_OK, $response->getStatusCode());
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertFalse($this->signedIn($first));
        self::assertFalse($this->signedIn($second));
    }

    public function testItEndsOnlyTheSessionsOfTheSidItNamesNotTheOtherSessionsOfThePerson(): void
    {
        $ended = $this->signIn();
        $this->provider->sid = 'sid_other';
        $kept = $this->signIn();

        self::assertSame(StatusCodeInterface::STATUS_OK, $this->logout(['sid' => 'sid_fake'])->getStatusCode());

        self::assertFalse($this->signedIn($ended));
        self::assertTrue($this->signedIn($kept));
    }

    public function testItEndsEverySessionOfThePersonWhenTheTokenNamesNoSid(): void
    {
        $first = $this->signIn();
        $this->provider->sid = null;
        $second = $this->signIn();
        $this->provider->person['sub'] = 'usr_someone_else';
        $someoneElse = $this->signIn();

        self::assertSame(
            StatusCodeInterface::STATUS_OK,
            $this->logout(['sid' => null, 'sub' => 'usr_fake'])->getStatusCode(),
        );

        self::assertFalse($this->signedIn($first));
        self::assertFalse($this->signedIn($second));
        self::assertTrue($this->signedIn($someoneElse));
    }

    public function testATokenWithASidEndsTheSessionsOfThatSidAloneNotEveryOneOfItsSub(): void
    {
        $kept = $this->signIn();
        $this->provider->sid = 'sid_other';
        $ended = $this->signIn();

        self::assertSame(
            StatusCodeInterface::STATUS_OK,
            $this->logout(['sid' => 'sid_other', 'sub' => 'usr_fake'])->getStatusCode(),
        );

        self::assertFalse($this->signedIn($ended));
        self::assertTrue($this->signedIn($kept));
    }

    public function testATokenForASessionTheApplicationDoesNotHaveIsAcceptedAndEndsNothing(): void
    {
        $session = $this->signIn();

        $response = $this->logout(['sid' => 'another-sid', 'sub' => 'someone-else']);

        self::assertSame(StatusCodeInterface::STATUS_OK, $response->getStatusCode());
        self::assertTrue($this->signedIn($session));
    }

    public function testItAcceptsTheTypWithItsApplicationPrefixATokenWithNoTypAndSeveralAudiences(): void
    {
        self::assertSame(
            StatusCodeInterface::STATUS_OK,
            $this->logout(header: ['typ' => 'application/logout+jwt'])->getStatusCode(),
        );
        self::assertSame(StatusCodeInterface::STATUS_OK, $this->logout(header: ['typ' => null])->getStatusCode());
        self::assertSame(
            StatusCodeInterface::STATUS_OK,
            $this->logout(['aud' => ['another-client', FakeProvider::CLIENT_ID]])->getStatusCode(),
        );
    }

    public function testItAcceptsATokenSignedWithTheIssuersOtherKeyByItsOwnAlgorithm(): void
    {
        self::assertSame(StatusCodeInterface::STATUS_OK, $this->logout(signedWith: 'rsa')->getStatusCode());
    }

    public function testItAcceptsAnIatFiveMinutesAwayEitherWay(): void
    {
        $now = $this->clock->now()->getTimestamp();

        self::assertSame(StatusCodeInterface::STATUS_OK, $this->logout(['iat' => $now - 300])->getStatusCode());
        self::assertSame(StatusCodeInterface::STATUS_OK, $this->logout(['iat' => $now + 300])->getStatusCode());
    }

    // The logout token's refusals (§2.6), each ending nothing.

    /**
     * @return iterable<string, array{array<string, mixed>, array<string, mixed>, string, string}>
     */
    public static function refusedTokens(): iterable
    {
        $now = (new FakeClock())->now()->getTimestamp();
        yield 'a typ other than logout+jwt' => [[], ['typ' => 'JWT'], 'issuer', 'signature'];
        yield 'an access token typ' => [[], ['typ' => 'at+jwt'], 'issuer', 'signature'];
        yield 'no signature (alg none)' => [[], [], 'none', 'signature'];
        yield 'a key the issuer never published' => [[], [], 'foreign', 'signature'];
        yield 'an unknown kid' => [[], ['kid' => 'not-a-key-of-the-issuer'], 'issuer', 'signature'];
        yield 'a shared-secret algorithm' => [[], [], 'hmac', 'signature'];
        yield 'another algorithm than the key\'s' => [[], [], 'pss', 'signature'];
        // Signed as an ID token is (§2.4): the issuer's EC key is for ES256, but the client is registered with RS256.
        yield 'an algorithm other than the client\'s' => [[], [], 'ec', 'signature'];
        yield 'another issuer' => [['iss' => 'https://evil.example.test'], [], 'issuer', 'issuer'];
        yield 'no issuer' => [['iss' => null], [], 'issuer', 'issuer'];
        yield 'another audience' => [['aud' => 'another-client'], [], 'issuer', 'audience'];
        yield 'audiences without this client' => [['aud' => ['a', 'b']], [], 'issuer', 'audience'];
        yield 'no audience' => [['aud' => null], [], 'issuer', 'audience'];
        yield 'an iat over five minutes old' => [['iat' => $now - 301, 'exp' => null], [], 'issuer', 'iat'];
        yield 'an iat over five minutes ahead' => [['iat' => $now + 301], [], 'issuer', 'iat'];
        yield 'no iat' => [['iat' => null], [], 'issuer', 'iat'];
        yield 'an iat that is no number' => [['iat' => 'now'], [], 'issuer', 'iat'];
        yield 'an expired token' => [['iat' => $now - 200, 'exp' => $now - 60], [], 'issuer', 'exp'];
        yield 'no events' => [['events' => null], [], 'issuer', 'event'];
        yield 'another event' => [['events' => ['https://example.test/other' => []]], [], 'issuer', 'event'];
        yield 'an event that is not an object' => [['events' => [self::EVENT => 'yes']], [], 'issuer', 'event'];
        yield 'neither sid nor sub' => [['sid' => null, 'sub' => null], [], 'issuer', 'subject'];
        yield 'an empty sid and sub' => [['sid' => '', 'sub' => ''], [], 'issuer', 'subject'];
        yield 'a nonce' => [['nonce' => 'a-nonce'], [], 'issuer', 'nonce'];
        yield 'no jti' => [['jti' => null], [], 'issuer', 'jti'];
        yield 'an empty jti' => [['jti' => ''], [], 'issuer', 'jti'];
    }

    /**
     * @param array<string, mixed> $claims
     * @param array<string, mixed> $header
     */
    #[DataProvider('refusedTokens')]
    public function testItRefusesALogoutTokenAndEndsNothing(
        array $claims,
        array $header,
        string $signedWith,
        string $reason,
    ): void {
        $session = $this->signIn();

        $this->assertInvalidRequest($this->logout($claims, $header, $signedWith));

        self::assertTrue($this->signedIn($session));
        self::assertSame($reason, $this->loggedReason());
    }

    public function testATokenNamingNoKeyIsVerifiedByTheIssuersOnlyKey(): void
    {
        // Back-Channel Logout §2.6 checks a logout token as an ID token: OpenID Connect Core §10.1 holds.
        $session = $this->signIn();
        $this->provider->jwks = ['keys' => [Tokens::keys()->ec->toPublic()->all()]];
        $this->clock->advance(KeySet::REFETCH_SECONDS);

        self::assertSame(StatusCodeInterface::STATUS_OK, $this->logout([], ['kid' => null])->getStatusCode());
        self::assertFalse($this->signedIn($session));
    }

    public function testATokenNamingNoKeyIsRefusedWhenSeveralKeysAreForItsAlgorithm(): void
    {
        $rsa = Tokens::keys()->rsa->toPublic()->all();
        $this->provider->jwks = ['keys' => [$rsa, ['kid' => 'rsa-2'] + $rsa]];
        $session = $this->signIn();

        $this->assertInvalidRequest($this->logout([], ['kid' => null]));
        self::assertTrue($this->signedIn($session));
        self::assertSame('signature', $this->loggedReason());
    }

    // The issuer is never called while a token is checked, once its keys are held (#52): an issuer may post the token
    // and answer nothing else until it is answered, as the OpenID Foundation's suite does.

    public function testATokenIsCheckedWithoutCallingTheIssuerOnceItsKeysAreHeld(): void
    {
        $session = $this->signIn();
        $discovery = $this->provider->sent(FakeProvider::DISCOVERY);
        $keys = $this->provider->sent(FakeProvider::JWKS);
        // Past discovery's max-age and the set's freshness, within the hour known keys are used.
        $this->clock->advance(KeySet::KNOWN_SECONDS - 1);

        self::assertSame(StatusCodeInterface::STATUS_OK, $this->logout()->getStatusCode());
        self::assertFalse($this->signedIn($session));
        self::assertSame($discovery, $this->provider->sent(FakeProvider::DISCOVERY));
        self::assertSame($keys, $this->provider->sent(FakeProvider::JWKS));
    }

    public function testABadTokenIsRefusedForItsOwnReasonWithoutCallingTheIssuer(): void
    {
        $this->signIn();
        $calls = count($this->provider->requests);
        $this->clock->advance(KeySet::KNOWN_SECONDS - 1);

        $this->assertInvalidRequest($this->logout(['iss' => 'https://evil.example.test']));
        self::assertSame('issuer', $this->loggedReason());
        self::assertCount($calls, $this->provider->requests);
    }

    public function testAKeyNoneHeldIsFetchedAtMostOnceAMinute(): void
    {
        $this->signIn();
        // The issuer's RSA key published again under a kid the sign-in never saw.
        $this->provider->jwks = ['keys' => [
            ...Tokens::keys()->jwks()['keys'],
            ['kid' => 'rsa-2'] + Tokens::keys()->rsa->toPublic()->all(),
        ]];
        $fetched = $this->provider->sent(FakeProvider::JWKS);
        $this->clock->advance(KeySet::REFETCH_SECONDS);

        $response = $this->logout([], ['kid' => 'rsa-2']);

        self::assertSame(StatusCodeInterface::STATUS_OK, $response->getStatusCode());
        self::assertSame($fetched + 1, $this->provider->sent(FakeProvider::JWKS));
    }

    public function testAFirstTokenWithNothingHeldFetchesTheKeys(): void
    {
        $response = $this->logout();

        self::assertSame(StatusCodeInterface::STATUS_OK, $response->getStatusCode());
        self::assertSame(1, $this->provider->sent(FakeProvider::JWKS));
    }

    public function testItAcceptsATokenOnceTheSameJtiAgainIsRefused(): void
    {
        $session = $this->signIn();
        $this->provider->sid = 'sid_other';
        $other = $this->signIn();

        self::assertSame(
            StatusCodeInterface::STATUS_OK,
            $this->logout(['jti' => 'the-same', 'sid' => 'sid_fake'])->getStatusCode(),
        );
        $this->assertInvalidRequest($this->logout(['jti' => 'the-same', 'sid' => 'sid_other']));

        self::assertFalse($this->signedIn($session));
        self::assertTrue($this->signedIn($other));
        self::assertSame('replayed', $this->loggedReason());
    }

    public function testATokenDatedNowIsRefusedAgainUntilItsWindowEnds(): void
    {
        $claims = ['jti' => 'the-same', 'iat' => $this->clock->now()->getTimestamp(), 'exp' => null];
        self::assertSame(StatusCodeInterface::STATUS_OK, $this->logout($claims)->getStatusCode());

        $this->clock->advance(300);
        $this->assertInvalidRequest($this->logout($claims));
        self::assertSame('replayed', $this->loggedReason());
        $this->clock->advance(1);
        self::assertSame('iat', $this->loggedReasonOf($this->logout($claims)));
    }

    public function testATokenIsRememberedForAsLongAsItCouldBeAccepted(): void
    {
        // Dated as far ahead as is accepted, and used at once: it stays acceptable until its iat is five minutes
        // past, ten minutes from now, and every replay until then is refused.
        $start = $this->clock->now()->getTimestamp();
        $claims = ['jti' => 'ahead', 'iat' => $start + 300, 'exp' => null];
        self::assertSame(StatusCodeInterface::STATUS_OK, $this->logout($claims)->getStatusCode());

        for ($second = 1; $second <= 600; ++$second) {
            $this->clock->advance(1);
            self::assertSame(
                StatusCodeInterface::STATUS_BAD_REQUEST,
                $this->logout($claims)->getStatusCode(),
                'replayed ' . $second . ' s later',
            );
        }
        $this->clock->advance(1);
        self::assertSame('iat', $this->loggedReasonOf($this->logout($claims)));
    }

    public function testATokenRefusedForAnotherReasonDoesNotSpendItsJti(): void
    {
        $this->assertInvalidRequest($this->logout(['jti' => 'kept', 'aud' => 'another-client']));
        $this->assertInvalidRequest($this->logout(['jti' => 'kept'], signedWith: 'foreign'));

        self::assertSame(StatusCodeInterface::STATUS_OK, $this->logout(['jti' => 'kept'])->getStatusCode());
    }

    public function testItIsRefusedWhenTheIssuersKeysCannotBeRead(): void
    {
        $this->provider->down = [FakeProvider::JWKS];

        $this->assertInvalidRequest($this->logout());
        self::assertSame('issuer_unavailable', $this->loggedReason());
    }

    // The request.

    /** @return iterable<string, array{string, string}> */
    public static function badRequests(): iterable
    {
        yield 'no logout_token' => ['', 'application/x-www-form-urlencoded'];
        yield 'another parameter' => ['token=abc', 'application/x-www-form-urlencoded'];
        yield 'an empty logout_token' => ['logout_token=', 'application/x-www-form-urlencoded'];
        yield 'two logout_tokens' => ['logout_token=a&logout_token=b', 'application/x-www-form-urlencoded'];
        yield 'a logout_token that is no JWT' => ['logout_token=not-a-jwt', 'application/x-www-form-urlencoded'];
        yield 'a JSON body' => ['{"logout_token":"a.b.c"}', 'application/json'];
        yield 'no content type' => ['logout_token=a.b.c', ''];
    }

    #[DataProvider('badRequests')]
    public function testItRefusesARequestBuiltWrong(string $body, string $contentType): void
    {
        $this->assertInvalidRequest($this->post($body, $contentType));
    }

    /** @return iterable<string, array{string}> */
    public static function otherContentTypes(): iterable
    {
        yield 'none' => [''];
        yield 'plain text' => ['text/plain'];
        yield 'multipart' => ['multipart/form-data; boundary=x'];
        yield 'JSON' => ['application/json'];
    }

    #[DataProvider('otherContentTypes')]
    public function testAGoodTokenIsRefusedInAnythingButAForm(string $contentType): void
    {
        $session = $this->signIn();

        $this->assertInvalidRequest(
            $this->post(http_build_query(['logout_token' => $this->provider->logoutToken()]), $contentType),
        );

        self::assertTrue($this->signedIn($session));
        self::assertSame('request', $this->loggedReason());
    }

    public function testTwoLogoutTokensAreRefusedEvenWhenBothAreGood(): void
    {
        $session = $this->signIn();

        $this->assertInvalidRequest($this->post(
            'logout_token=' . $this->provider->logoutToken() . '&logout_token=' . $this->provider->logoutToken(),
        ));

        self::assertTrue($this->signedIn($session));
    }

    public function testItTakesAFormWhoseContentTypeHasACharset(): void
    {
        $response = $this->post(
            http_build_query(['logout_token' => $this->provider->logoutToken()]),
            'Application/X-WWW-Form-Urlencoded; charset=UTF-8',
        );

        self::assertSame(StatusCodeInterface::STATUS_OK, $response->getStatusCode());
    }

    public function testItAnswersOnlyAPost(): void
    {
        $response = $this->routes->handle($this->get(self::ROUTE));

        self::assertSame(StatusCodeInterface::STATUS_METHOD_NOT_ALLOWED, $response->getStatusCode());
        self::assertSame(RequestMethodInterface::METHOD_POST, $response->getHeaderLine('Allow'));
    }

    public function testNothingItLogsCarriesAToken(): void
    {
        $this->signIn();
        $this->logout();
        $this->logout(['aud' => 'another-client']);
        $this->logout(signedWith: 'foreign');

        $logged = json_encode($this->logger->lines, JSON_THROW_ON_ERROR);
        foreach ($this->provider->secrets as $secret) {
            self::assertStringNotContainsString($secret, $logged);
        }
    }
}
