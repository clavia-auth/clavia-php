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
use Clavia\Sdk\Application\DpopKey;
use Clavia\Sdk\Application\Handle;
use Clavia\Sdk\Application\ReturnTo;
use Clavia\Sdk\Application\Routes;
use Clavia\Sdk\Application\Session;
use Clavia\Sdk\Application\SessionKeys;
use Clavia\Sdk\Application\Settings;
use Clavia\Sdk\Application\SignInAttempt;
use Clavia\Sdk\Application\SignInRefusal;
use Clavia\Sdk\Application\SignInRefused;
use Clavia\Sdk\Application\StepUpRequired;
use Clavia\Sdk\Application\TokenSet;
use Clavia\Sdk\Discovery;
use Clavia\Sdk\InMemoryReplayCache;
use Clavia\Sdk\Internal\DpopProof;
use Clavia\Sdk\Internal\Sealing;
use Clavia\Sdk\Issuer;
use Clavia\Sdk\Test\Unit\Fake\ArrayCache;
use Clavia\Sdk\Test\Unit\Fake\FakeClock;
use Clavia\Sdk\Test\Unit\Fake\RecordingLogger;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use InvalidArgumentException;
use Nyholm\Psr7\Factory\Psr17Factory;
use Override;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use RuntimeException;
use Throwable;

use function array_column;
use function array_filter;
use function array_map;
use function array_unique;
use function array_values;
use function base64_decode;
use function base64_encode;
use function count;
use function explode;
use function hash;
use function is_array;
use function json_decode;
use function json_encode;
use function parse_str;
use function parse_url;
use function preg_match;
use function print_r;
use function rtrim;
use function sprintf;
use function strlen;
use function strpos;
use function strtr;
use function substr;
use function max;
use function var_export;

use const JSON_THROW_ON_ERROR;
use const PHP_URL_QUERY;

/**
 * DPoP for the application (RFC 9449; clavia's `docs/design/sdks.md` §2 _DPoP (application)_, §5.1): one ES256 key
 * per session, made at sign-in and sealed with the attempt, then the session; proofs at the pushed request, the
 * token endpoint, userinfo and the refresh, with the issuer's nonces followed once; and `send()`, which attaches the
 * session's token, as `Bearer` or as `DPoP` with its proof. The ports of `@clavia-auth/core`'s
 * `test/sign-in/dpop.test.ts`, against a fake provider that checks proofs as Clavia does.
 */
final class DpopTest extends TestCase
{
    private const string APP = 'https://app.example.test';

    private FakeClock $clock;
    private FakeProvider $provider;
    private RecordingLogger $logger;
    private Psr17Factory $factory;
    private RecordingSessionStore $sessions;
    private SessionKeys $keys;
    private Authentication $authentication;

    private RecordingAttemptStore $attempts;

    /** @var list<RequestInterface> what the API was sent */
    private array $apiSeen = [];

    #[Override]
    protected function setUp(): void
    {
        $this->clock = new FakeClock();
        $this->provider = new FakeProvider($this->clock->now()->getTimestamp(), clock: $this->clock);
        $this->logger = new RecordingLogger();
        $this->factory = new Psr17Factory();
        $this->sessions = new RecordingSessionStore($this->clock);
        $this->keys = SessionKeys::fromKeys([SessionKeys::generate()]);
        $this->attempts = new RecordingAttemptStore($this->clock);
        $this->configure(true);
    }

    private function configure(bool $dpop): void
    {
        $issuer = Issuer::fromUrl(FakeProvider::ISSUER);
        $settings = Settings::of($issuer, FakeProvider::CLIENT_ID, FakeProvider::CLIENT_SECRET, self::APP, $this->keys);
        $this->authentication = new Authentication(
            $dpop ? $settings->withDpop() : $settings,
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
        );
    }

    public function testIsOffByDefault(): void
    {
        $settings = Settings::of(
            Issuer::fromUrl(FakeProvider::ISSUER),
            FakeProvider::CLIENT_ID,
            FakeProvider::CLIENT_SECRET,
            self::APP,
            $this->keys,
        );

        self::assertFalse($settings->dpop);
        self::assertTrue($settings->withDpop()->dpop);
        self::assertFalse($settings->withDpop()->withDpop(false)->dpop);
        self::assertFalse($settings->withAudience('https://api.example.test')->dpop);
        self::assertTrue($settings->withDpop()->withScopes(['read'])->dpop);
        self::assertSame(true, $settings->withDpop()->__debugInfo()['dpop']);
    }

    public function testWithoutItThereIsNoProofNoKeyAndBearerTokens(): void
    {
        $this->configure(false);
        [, $handle] = $this->signIn();

        self::assertSame([], $this->provider->proofs);
        foreach ($this->provider->requests as $request) {
            self::assertArrayNotHasKey('DPoP', $request['headers']);
        }
        self::assertNull($this->stored($handle)?->tokens->dpopKey);
        self::assertNull($this->openAttempt(0)->dpopKey);
        self::assertStringStartsWith(
            'Bearer ',
            $this->provider->requestsTo(FakeProvider::USERINFO)[0]['headers']['Authorization'][0] ?? '',
        );
    }

    public function testMakesAKeyAtSignInSealedWithTheAttemptAndThenTheSession(): void
    {
        $this->provider->requireDpop = true;
        [, $handle] = $this->signIn();

        $attemptKey = $this->openAttempt(0)->dpopKey;
        $sessionKey = $this->stored($handle)?->tokens->dpopKey;
        self::assertInstanceOf(DpopKey::class, $attemptKey);
        self::assertInstanceOf(DpopKey::class, $sessionKey);
        self::assertSame($attemptKey->privateJwk(), $sessionKey->privateJwk());
        // The records hold it sealed: the store never sees it.
        self::assertStringNotContainsString($sessionKey->privateJwk()['d'], $this->attempts->puts[0]['record']);
        self::assertStringNotContainsString(
            $sessionKey->privateJwk()['d'],
            (string) $this->sessions->read((string) Handle::fromCookie($handle)?->digest()),
        );
    }

    public function testEachSessionHasAKeyOfItsOwn(): void
    {
        [, $first] = $this->signIn();
        [, $second] = $this->signIn();

        $one = $this->stored($first)?->tokens->dpopKey?->thumbprint();
        $two = $this->stored($second)?->tokens->dpopKey?->thumbprint();
        self::assertNotNull($one);
        self::assertNotNull($two);
        self::assertNotSame($one, $two);
        self::assertNotSame(
            $this->openAttempt(0)->dpopKey?->thumbprint(),
            $this->openAttempt(1)->dpopKey?->thumbprint(),
        );
    }

    public function testSignsInWithProofsAtThePushedRequestTheTokenEndpointAndUserinfoByTheSessionsKey(): void
    {
        $this->provider->requireDpop = true;
        [, $handle] = $this->signIn();

        $session = $this->stored($handle);
        $key = $session?->tokens->dpopKey;
        self::assertNotNull($key);
        $proofs = $this->proofs();
        self::assertSame(
            [FakeProvider::PAR, FakeProvider::TOKEN, FakeProvider::USERINFO],
            array_column($proofs, 'url'),
        );
        foreach ($proofs as $proof) {
            self::assertNull($proof['refused'], var_export($proof, true));
            self::assertSame('dpop+jwt', $proof['header']['typ'] ?? null);
            self::assertSame('ES256', $proof['header']['alg'] ?? null);
            self::assertSame($key->publicJwk(), $proof['header']['jwk'] ?? null, 'the public key alone');
        }
        [$par, $token, $userinfo] = [self::nth($proofs, 0), self::nth($proofs, 1), self::nth($proofs, 2)];
        self::assertSame(RequestMethodInterface::METHOD_POST, $par['claims']['htm'] ?? null);
        self::assertSame(FakeProvider::PAR, $par['claims']['htu'] ?? null);
        self::assertSame(FakeProvider::TOKEN, $token['claims']['htu'] ?? null);
        self::assertArrayNotHasKey('ath', $par['claims']);
        self::assertArrayNotHasKey('ath', $token['claims'], 'no access token goes to the token endpoint');
        self::assertSame(RequestMethodInterface::METHOD_GET, $userinfo['claims']['htm'] ?? null);
        self::assertSame(FakeProvider::USERINFO, $userinfo['claims']['htu'] ?? null);
        self::assertSame($this->clock->now()->getTimestamp(), $token['claims']['iat'] ?? null);
        self::assertCount(3, array_unique(array_map(
            static fn (array $proof): string => (string) ($proof['claims']['jti'] ?? ''),
            $proofs,
        )));

        // Userinfo takes the bound token as DPoP, with a proof naming it, which the SDK's own API check accepts.
        $accessToken = (string) $session?->tokens->accessToken;
        $sent = $this->provider->requestsTo(FakeProvider::USERINFO)[0];
        self::assertSame('DPoP ' . $accessToken, $sent['headers']['Authorization'][0] ?? null);
        self::assertSame(self::hashOf($accessToken), $userinfo['claims']['ath'] ?? null);
        self::assertTrue(DpopProof::holds(
            $sent['headers']['DPoP'][0] ?? '',
            RequestMethodInterface::METHOD_GET,
            FakeProvider::USERINFO,
            $accessToken,
            $key->thumbprint(),
            $this->clock->now()->getTimestamp(),
            InMemoryReplayCache::forDevelopment($this->clock),
        ));
    }

    public function testBindsTheCodeByTheKeysThumbprintWhenTheIssuerHasNoPushedRequests(): void
    {
        $this->provider->par = false;
        $this->provider->requireDpop = true;
        $routes = new Routes($this->authentication);

        $started = $routes->handle($this->get(self::APP . '/auth/sign-in'));
        parse_str((string) parse_url($started->getHeaderLine('Location'), PHP_URL_QUERY), $query);
        $key = $this->openAttempt(0)->dpopKey;
        self::assertSame($key?->thumbprint(), $query['dpop_jkt'] ?? null);

        $attemptCookie = explode(';', $started->getHeader('Set-Cookie')[0] ?? '')[0];
        $callback = $this->provider->authorize($started->getHeaderLine('Location'));
        $done = $routes->handle($this->get($callback, $attemptCookie));
        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $done->getStatusCode());
    }

    public function testRefreshesWithAProofByTheSameKeyWhichStaysInTheSession(): void
    {
        $this->provider->requireDpop = true;
        [$request, $handle] = $this->signIn();
        $before = $this->stored($handle)?->tokens;
        $this->clock->advance(300);

        $token = $this->authentication->accessToken($request);

        self::assertSame(1, $this->provider->refreshes);
        self::assertNotSame($before?->accessToken, $token);
        $after = $this->stored($handle)?->tokens;
        self::assertSame($token, $after?->accessToken);
        self::assertSame($before?->dpopKey?->privateJwk(), $after?->dpopKey?->privateJwk());
        $refresh = self::nth($this->proofs(), 3);
        self::assertSame(FakeProvider::TOKEN, $refresh['url']);
        self::assertNull($refresh['refused']);
        self::assertSame($before?->dpopKey?->publicJwk(), $refresh['header']['jwk'] ?? null);
        self::assertArrayNotHasKey('ath', $refresh['claims']);
    }

    public function testFollowsTheIssuersNonceAtThePushedRequestOnceAndKeepsSendingIt(): void
    {
        $this->provider->requireDpop = true;
        $this->provider->dpopNonce = 'nonce-1';

        $this->signIn();

        $par = $this->proofsAt(FakeProvider::PAR);
        self::assertCount(2, $par);
        self::assertSame('nonce', self::nth($par, 0)['refused']);
        self::assertArrayNotHasKey('nonce', self::nth($par, 0)['claims']);
        self::assertSame('nonce-1', self::nth($par, 1)['claims']['nonce'] ?? null);
        self::assertNull(self::nth($par, 1)['refused']);
        // Kept for the origin: the token request and userinfo carry it from the first.
        self::assertCount(1, $this->proofsAt(FakeProvider::TOKEN));
        self::assertSame('nonce-1', self::nth($this->proofsAt(FakeProvider::TOKEN), 0)['claims']['nonce'] ?? null);
        self::assertSame('nonce-1', self::nth($this->proofsAt(FakeProvider::USERINFO), 0)['claims']['nonce'] ?? null);
    }

    public function testFollowsTheIssuersNonceAtTheTokenEndpointOnce(): void
    {
        $this->provider->requireDpop = true;
        $routes = new Routes($this->authentication);
        $started = $routes->handle($this->get(self::APP . '/auth/sign-in'));
        $attemptCookie = explode(';', $started->getHeader('Set-Cookie')[0] ?? '')[0];
        $callback = $this->provider->authorize($started->getHeaderLine('Location'));
        $this->provider->dpopNonce = 'nonce-2';

        $done = $routes->handle($this->get($callback, $attemptCookie));

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $done->getStatusCode());
        $token = $this->proofsAt(FakeProvider::TOKEN);
        self::assertCount(2, $token);
        self::assertSame('nonce', self::nth($token, 0)['refused']);
        self::assertSame('nonce-2', self::nth($token, 1)['claims']['nonce'] ?? null);
        self::assertNotSame(
            self::nth($token, 0)['claims']['jti'] ?? null,
            self::nth($token, 1)['claims']['jti'] ?? null,
        );
        self::assertCount(1, $this->proofsAt(FakeProvider::USERINFO));
    }

    public function testFollowsTheIssuersNonceAtTheRefreshOnce(): void
    {
        $this->provider->requireDpop = true;
        [$request] = $this->signIn();
        $this->clock->advance(300);
        $this->provider->dpopNonce = 'nonce-3';

        self::assertNotNull($this->authentication->accessToken($request));

        self::assertSame(1, $this->provider->refreshes, 'the refresh token presented once: at the retry');
        $refreshes = $this->proofsAt(FakeProvider::TOKEN);
        self::assertCount(3, $refreshes, 'the code, then the refresh twice');
        self::assertSame('nonce', self::nth($refreshes, 1)['refused']);
        self::assertSame('nonce-3', self::nth($refreshes, 2)['claims']['nonce'] ?? null);
    }

    public function testAsksForTheIssuersNonceOnceAtThePushedRequestNeverInALoop(): void
    {
        $this->provider->dpopNonce = 'nonce-1';
        $this->provider->rotateNonce = true;

        $started = (new Routes($this->authentication))->handle($this->get(self::APP . '/auth/sign-in'));

        self::assertSame(StatusCodeInterface::STATUS_BAD_GATEWAY, $started->getStatusCode());
        self::assertSame(2, $this->provider->sent(FakeProvider::PAR));
    }

    public function testAsksForTheIssuersNonceOnceAtTheTokenEndpointNeverInALoop(): void
    {
        $routes = new Routes($this->authentication);
        $started = $routes->handle($this->get(self::APP . '/auth/sign-in'));
        $attemptCookie = explode(';', $started->getHeader('Set-Cookie')[0] ?? '')[0];
        $callback = $this->provider->authorize($started->getHeaderLine('Location'));
        $this->provider->dpopNonce = 'nonce-2';
        $this->provider->rotateNonce = true;

        $done = $routes->handle($this->get($callback, $attemptCookie));

        self::assertSame(StatusCodeInterface::STATUS_BAD_GATEWAY, $done->getStatusCode());
        self::assertSame(2, $this->provider->sent(FakeProvider::TOKEN));
    }

    public function testAsksForTheIssuersNonceOnceAtTheRefreshNeverInALoopAndKeepsTheSession(): void
    {
        [$request, $handle] = $this->signIn();
        $this->clock->advance(300);
        $this->provider->dpopNonce = 'nonce-3';
        $this->provider->rotateNonce = true;

        $refused = $this->refusal(fn (): mixed => $this->authentication->accessToken($request));

        self::assertSame(SignInRefusal::ProviderError, $refused->reason);
        self::assertSame('use_dpop_nonce', $refused->errorCode);
        self::assertSame(3, $this->provider->sent(FakeProvider::TOKEN), 'the code, then the refresh twice');
        self::assertNotNull($this->stored($handle));
    }

    public function testAsksForUserinfosNonceOnce(): void
    {
        $routes = new Routes($this->authentication);
        $started = $routes->handle($this->get(self::APP . '/auth/sign-in'));
        $attemptCookie = explode(';', $started->getHeader('Set-Cookie')[0] ?? '')[0];
        $callback = $this->provider->authorize($started->getHeaderLine('Location'));
        // The token endpoint asks for no nonce; userinfo, a resource, does (RFC 9449 §9).
        $this->provider->resourceNonce = 'nonce-userinfo';

        $done = $routes->handle($this->get($callback, $attemptCookie));

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $done->getStatusCode());
        $userinfo = $this->proofsAt(FakeProvider::USERINFO);
        self::assertCount(2, $userinfo);
        self::assertSame('nonce', self::nth($userinfo, 0)['refused']);
        self::assertSame('nonce-userinfo', self::nth($userinfo, 1)['claims']['nonce'] ?? null);
    }

    public function testRefusesABearerTokenAnsweringAProof(): void
    {
        $this->provider->tokenAnswer = ['token_type' => 'Bearer'];

        self::assertSame(StatusCodeInterface::STATUS_BAD_GATEWAY, $this->signInStatus());
    }

    public function testRefusesADpopTokenWithoutDpop(): void
    {
        $this->configure(false);
        $this->provider->tokenAnswer = ['token_type' => 'DPoP'];

        self::assertSame(StatusCodeInterface::STATUS_BAD_GATEWAY, $this->signInStatus());
    }

    public function testRefusesARefreshedTokenThatIsNotBound(): void
    {
        [$request, $handle] = $this->signIn();
        $this->clock->advance(300);
        $this->provider->tokenAnswer = ['token_type' => 'Bearer'];

        $refused = $this->refusal(fn (): mixed => $this->authentication->accessToken($request));

        self::assertSame(SignInRefusal::ProviderError, $refused->reason);
        self::assertNotNull($this->stored($handle));
    }

    public function testRefusesASignInWhoseTokenIsBoundToAnotherKey(): void
    {
        $this->provider->bindTo = DpopKey::generate()->thumbprint();

        self::assertSame(StatusCodeInterface::STATUS_BAD_GATEWAY, $this->signInStatus());
        // The proof was good: the token is bound to a key the SDK does not hold, and userinfo refused it.
        self::assertCount(1, $this->proofsAt(FakeProvider::USERINFO));
        self::assertNull(self::nth($this->proofsAt(FakeProvider::USERINFO), 0)['refused']);
    }

    public function testIsRefusedByAnIssuerThatRequiresProofsWhenOff(): void
    {
        $this->configure(false);
        $this->provider->requireDpop = true;

        self::assertSame(StatusCodeInterface::STATUS_BAD_GATEWAY, $this->signInStatus());
    }

    public function testRefusesASealedKeyThatIsNotOne(): void
    {
        $key = DpopKey::generate();
        $other = DpopKey::generate();
        $jwk = $key->privateJwk();

        $refused = 0;
        $wrongs = [
                ['x' => $other->x] + $jwk,
                ['d' => $other->privateJwk()['d']] + $jwk,
                ['crv' => 'P-384'] + $jwk,
                ['kty' => 'OKP'] + $jwk,
                ['d' => 'AA'] + $jwk,
                ['d' => 'not base64url!'] + $jwk,
                $key->publicJwk(),
            ];
        foreach ($wrongs as $wrong) {
            try {
                DpopKey::fromJwk($wrong);
                self::fail('A key that is not one was taken: ' . json_encode($wrong, JSON_THROW_ON_ERROR));
            } catch (InvalidArgumentException) {
                ++$refused;
            }
        }
        self::assertSame(count($wrongs), $refused);
        self::assertSame($jwk, DpopKey::fromJwk($jwk)->privateJwk());
        self::assertStringNotContainsString($jwk['d'], print_r($key, true));
        self::assertStringNotContainsString($jwk['d'], print_r(SignInAttempt::begin(
            's',
            'n',
            'v',
            ReturnTo::root(),
            dpopKey: $key,
        ), true));
        self::assertStringNotContainsString(
            $jwk['d'],
            print_r(TokenSet::issued('at', 1, null, 'id', [], $key), true),
        );
    }

    public function testEverySignatureVerifiesTheShortOnesIncluded(): void
    {
        // About one ES256 signature in 128 has an r or an s shorter than 32 bytes, which must be padded on the left
        // (RFC 7518 §3.4). Two thousand proofs make missing one about one chance in six million.
        $key = DpopKey::generate();
        $now = $this->clock->now()->getTimestamp();
        $seen = [];
        for ($i = 0; $i < 2_000; ++$i) {
            $checked = FakeProvider::checkProof(
                $key->proof(RequestMethodInterface::METHOD_POST, FakeProvider::TOKEN, $now),
                RequestMethodInterface::METHOD_POST,
                FakeProvider::TOKEN,
                $now,
                null,
                $seen,
            );
            self::assertSame($key->thumbprint(), $checked['jkt'] ?? null, 'proof ' . $i);
        }
    }

    public function testAProofNamesItsUrlWithoutQueryOrFragmentAndAFreshJti(): void
    {
        $key = DpopKey::generate();
        $now = $this->clock->now()->getTimestamp();
        $seen = [];

        $first = FakeProvider::checkProof(
            $key->proof(RequestMethodInterface::METHOD_GET, FakeProvider::API . '?month=11#top', $now, 'at'),
            RequestMethodInterface::METHOD_GET,
            FakeProvider::API,
            $now,
            'at',
            $seen,
        );
        $second = FakeProvider::checkProof(
            $key->proof(RequestMethodInterface::METHOD_POST, FakeProvider::TOKEN, $now, null, 'n-1'),
            RequestMethodInterface::METHOD_POST,
            FakeProvider::TOKEN,
            $now,
            null,
            $seen,
        );

        self::assertSame($key->thumbprint(), $first['jkt'] ?? null, var_export($first, true));
        self::assertSame(FakeProvider::API, $first['claims']['htu'] ?? null);
        self::assertSame($key->thumbprint(), $second['jkt'] ?? null, var_export($second, true));
        self::assertSame('n-1', $second['claims']['nonce'] ?? null);
        self::assertArrayNotHasKey('ath', $second['claims']);
    }

    public function testNothingItLogsThrowsOrShowsCarriesTheKeyATokenOrAProof(): void
    {
        $this->provider->requireDpop = true;
        [$request, $handle] = $this->signIn();
        $key = $this->stored($handle)?->tokens->dpopKey;
        self::assertNotNull($key);
        $secrets = [...$this->provider->secrets, $key->privateJwk()['d']];
        // And failures: a nonce never satisfied, a refusal by the API.
        $this->clock->advance(300);
        $this->provider->dpopNonce = 'nonce-x';
        $this->provider->rotateNonce = true;
        $thrown = [];
        try {
            $this->authentication->accessToken($request);
        } catch (Throwable $error) {
            $thrown[] = $error;
        }
        $this->provider->dpopNonce = null;
        $this->provider->api = fn (RequestInterface $call): ResponseInterface => $this->factory
            ->createResponse(StatusCodeInterface::STATUS_UNAUTHORIZED)
            ->withHeader('WWW-Authenticate', 'DPoP error="insufficient_user_authentication"');
        try {
            $this->authentication->send($request, $this->factory->createRequest('GET', FakeProvider::API));
        } catch (Throwable $error) {
            $thrown[] = $error;
        }
        self::assertCount(2, $thrown);

        $shown = json_encode($this->logger->lines, JSON_THROW_ON_ERROR) . print_r($this->stored($handle), true);
        foreach ($thrown as $error) {
            for ($cause = $error; $cause !== null; $cause = $cause->getPrevious()) {
                $shown .= $cause->getMessage();
            }
        }
        foreach ([...$secrets, ...$this->provider->secrets] as $secret) {
            $at = strpos($shown, $secret);
            self::assertFalse($at, sprintf('a secret is shown: …%s…', substr($shown, max(0, (int) $at - 300), 300)));
        }
    }

    public function testSendIsNullWithoutASessionAndSendsNothing(): void
    {
        $this->recordApi();

        self::assertNull($this->authentication->send(
            $this->get(self::APP . '/reports'),
            $this->factory->createRequest(RequestMethodInterface::METHOD_GET, FakeProvider::API),
        ));
        self::assertSame([], $this->apiSeen);
    }

    public function testSendsASessionsTokenAsBearerWithoutDpop(): void
    {
        $this->configure(false);
        [$request, $handle] = $this->signIn();
        $this->recordApi();

        $answer = $this->authentication->send(
            $request,
            $this->factory->createRequest(RequestMethodInterface::METHOD_GET, FakeProvider::API),
        );

        self::assertSame(StatusCodeInterface::STATUS_OK, $answer?->getStatusCode());
        self::assertCount(1, $this->apiSeen);
        self::assertSame(
            'Bearer ' . (string) $this->stored($handle)?->tokens->accessToken,
            $this->apiSeen[0]->getHeaderLine('Authorization'),
        );
        self::assertFalse($this->apiSeen[0]->hasHeader('DPoP'));
    }

    public function testSendsABoundTokenAsDpopWithAProofNamingItNeverAsBearer(): void
    {
        $this->provider->requireDpop = true;
        [$request, $handle] = $this->signIn();
        $this->recordApi();
        $tokens = $this->stored($handle)?->tokens;
        $accessToken = (string) $tokens?->accessToken;

        $answer = $this->authentication->send(
            $request,
            $this->factory->createRequest(
                RequestMethodInterface::METHOD_POST,
                'https://reader:pw@' . substr(FakeProvider::API, strlen('https://')) . '?month=11#top',
            )
                ->withHeader('Content-Type', 'application/json')
                ->withBody($this->factory->createStream('{"month":"2026-11"}')),
        );

        self::assertSame(StatusCodeInterface::STATUS_OK, $answer?->getStatusCode());
        $sent = $this->apiSeen[0];
        self::assertSame('DPoP ' . $accessToken, $sent->getHeaderLine('Authorization'));
        self::assertSame('{"month":"2026-11"}', (string) $sent->getBody());
        $proof = $sent->getHeaderLine('DPoP');
        $seen = [];
        $checked = FakeProvider::checkProof(
            $proof,
            RequestMethodInterface::METHOD_POST,
            FakeProvider::API,
            $this->clock->now()->getTimestamp(),
            $accessToken,
            $seen,
        );
        self::assertSame($tokens?->dpopKey?->thumbprint(), $checked['jkt'] ?? null, var_export($checked, true));
        self::assertSame(FakeProvider::API, $checked['claims']['htu'] ?? null, 'no credentials, query or fragment');
        self::assertSame(self::hashOf($accessToken), $checked['claims']['ath'] ?? null);
        self::assertTrue(DpopProof::holds(
            $proof,
            RequestMethodInterface::METHOD_POST,
            FakeProvider::API,
            $accessToken,
            (string) $tokens?->dpopKey?->thumbprint(),
            $this->clock->now()->getTimestamp(),
            InMemoryReplayCache::forDevelopment($this->clock),
        ));
    }

    public function testEachCallHasAProofOfItsOwn(): void
    {
        [$request] = $this->signIn();
        $this->recordApi();
        $call = $this->factory->createRequest(RequestMethodInterface::METHOD_GET, FakeProvider::API);

        $this->authentication->send($request, $call);
        $this->authentication->send($request, $call);

        self::assertNotSame($this->apiSeen[0]->getHeaderLine('DPoP'), $this->apiSeen[1]->getHeaderLine('DPoP'));
        self::assertNotSame(
            self::claims($this->apiSeen[0])['jti'] ?? null,
            self::claims($this->apiSeen[1])['jti'] ?? null,
        );
    }

    public function testAsksTheApiAgainOnceWithItsNonce(): void
    {
        [$request] = $this->signIn();
        $this->recordApi(askNonce: 1);

        $answer = $this->authentication->send(
            $request,
            $this->factory->createRequest(RequestMethodInterface::METHOD_POST, FakeProvider::API)
                ->withBody($this->factory->createStream('{"month":"2026-11"}')),
        );

        self::assertSame(StatusCodeInterface::STATUS_OK, $answer?->getStatusCode());
        self::assertCount(2, $this->apiSeen);
        self::assertArrayNotHasKey('nonce', self::claims($this->apiSeen[0]));
        self::assertSame('api-nonce-1', self::claims($this->apiSeen[1])['nonce'] ?? null);
        self::assertSame('{"month":"2026-11"}', (string) $this->apiSeen[1]->getBody(), 'the body again');

        // Kept for the API's origin: the next call carries it from the first.
        $this->authentication->send($request, $this->factory->createRequest('GET', FakeProvider::API));
        self::assertCount(3, $this->apiSeen);
        self::assertSame('api-nonce-1', self::claims($this->apiSeen[2])['nonce'] ?? null);
    }

    public function testAsksTheApiAgainOnceOnlyAndGivesBackItsAnswer(): void
    {
        [$request] = $this->signIn();
        $this->recordApi(askNonce: 5);

        $answer = $this->authentication->send(
            $request,
            $this->factory->createRequest(RequestMethodInterface::METHOD_GET, FakeProvider::API),
        );

        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $answer?->getStatusCode());
        self::assertCount(2, $this->apiSeen);
    }

    public function testThrowsStepUpRequiredWhenTheApiAsksForAStrongerSignIn(): void
    {
        [$request] = $this->signIn();
        $this->provider->api = fn (RequestInterface $call): ResponseInterface => $this->factory
            ->createResponse(StatusCodeInterface::STATUS_UNAUTHORIZED)
            ->withHeader(
                'WWW-Authenticate',
                'DPoP error="insufficient_user_authentication", acr_values="urn:example:acr:mfa", max_age="300"',
            );

        try {
            $this->authentication->send($request, $this->factory->createRequest('GET', FakeProvider::API));
            self::fail('No step-up was thrown.');
        } catch (StepUpRequired $stepUp) {
            self::assertSame('urn:example:acr:mfa', $stepUp->acrValues);
            self::assertSame(300, $stepUp->maxAge);
        }
    }

    public function testGivesBackAnyOtherRefusalAsTheApiAnsweredIt(): void
    {
        [$request] = $this->signIn();
        $this->provider->api = fn (RequestInterface $call): ResponseInterface => $this->factory
            ->createResponse(StatusCodeInterface::STATUS_FORBIDDEN)
            ->withHeader('WWW-Authenticate', 'DPoP error="insufficient_scope"')
            ->withBody($this->factory->createStream('no'));

        $answer = $this->authentication->send($request, $this->factory->createRequest('GET', FakeProvider::API));

        self::assertSame(StatusCodeInterface::STATUS_FORBIDDEN, $answer?->getStatusCode());
        self::assertSame('no', (string) $answer?->getBody());
    }

    public function testRefreshesFirstWhenTheTokenIsDueAsAccessTokenDoes(): void
    {
        [$request, $handle] = $this->signIn();
        $this->recordApi();
        $this->clock->advance(300);

        $this->authentication->send($request, $this->factory->createRequest('GET', FakeProvider::API));

        self::assertSame(1, $this->provider->refreshes);
        self::assertSame(
            'DPoP ' . (string) $this->stored($handle)?->tokens->accessToken,
            $this->apiSeen[0]->getHeaderLine('Authorization'),
        );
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
        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $done->getStatusCode(), $this->explain());
        $cookie = explode(';', $done->getHeader('Set-Cookie')[1] ?? '')[0];
        self::assertSame(1, preg_match('/^__Host-clavia_session=([\w-]{43})$/D', $cookie, $match));

        return [$this->get(self::APP . '/reports', $cookie), $match[1]];
    }

    /** The status a sign-in's callback answers. */
    private function signInStatus(): int
    {
        $routes = new Routes($this->authentication);
        $started = $routes->handle($this->get(self::APP . '/auth/sign-in'));
        $attemptCookie = explode(';', $started->getHeader('Set-Cookie')[0] ?? '')[0];
        $callback = $this->provider->authorize($started->getHeaderLine('Location'));

        return $routes->handle($this->get($callback, $attemptCookie))->getStatusCode();
    }

    /**
     * The API answers `200`, and records what it was sent; its first \$askNonce calls are answered `use_dpop_nonce`,
     * each with a new nonce, `api-nonce-1` first (RFC 9449 §9).
     */
    private function recordApi(int $askNonce = 0): void
    {
        $asked = 0;
        $this->provider->api = function (RequestInterface $call) use ($askNonce, &$asked): ResponseInterface {
            $this->apiSeen[] = $call;
            if ($asked < $askNonce) {
                ++$asked;

                return $this->factory->createResponse(StatusCodeInterface::STATUS_UNAUTHORIZED)
                    ->withHeader('WWW-Authenticate', 'DPoP error="use_dpop_nonce"')
                    ->withHeader('DPoP-Nonce', 'api-nonce-' . $asked);
            }

            return $this->factory->createResponse(StatusCodeInterface::STATUS_OK)
                ->withHeader('Content-Type', 'application/json')
                ->withBody($this->factory->createStream('{"reports":[]}'));
        };
    }

    /** @return array<array-key, mixed> the claims of the DPoP proof \$call carries */
    private static function claims(RequestInterface $call): array
    {
        $parts = explode('.', $call->getHeaderLine('DPoP'));
        /** @var mixed $claims */
        $claims = json_decode(base64_decode(strtr($parts[1] ?? '', '-_', '+/')), true);

        return is_array($claims) ? $claims : [];
    }

    /**
     * @return list<array{
     *     url: string,
     *     header: array<array-key, mixed>,
     *     claims: array<array-key, mixed>,
     *     refused: ?string,
     * }>
     */
    private function proofs(): array
    {
        return $this->provider->proofs;
    }

    /**
     * @return list<array{
     *     url: string,
     *     header: array<array-key, mixed>,
     *     claims: array<array-key, mixed>,
     *     refused: ?string,
     * }>
     */
    private function proofsAt(string $url): array
    {
        return array_values(array_filter(
            $this->provider->proofs,
            static fn (array $proof): bool => $proof['url'] === $url,
        ));
    }

    /**
     * @template T
     * @param list<T> $list
     * @return T
     */
    private static function nth(array $list, int $index): mixed
    {
        return $list[$index] ?? self::fail(sprintf('There is no item %d.', $index));
    }

    /** The \$index-th attempt put in the store, opened with the session keys under its state. */
    private function openAttempt(int $index): SignInAttempt
    {
        $put = $this->attempts->puts[$index] ?? throw new RuntimeException('No attempt was put.');

        return Sealing::openAttempt($this->keys, $put['state'], $put['record'])
            ?? throw new RuntimeException('The attempt does not open.');
    }

    private function stored(string $handle): ?Session
    {
        $key = (string) Handle::fromCookie($handle)?->digest();
        $sealed = $this->sessions->read($key);

        return $sealed === null ? null : Sealing::openSession($this->keys, $key, $sealed);
    }

    /** @param callable(): mixed $call */
    private function refusal(callable $call): SignInRefused
    {
        try {
            $call();
        } catch (SignInRefused $refused) {
            return $refused;
        }
        self::fail('The call succeeded.');
    }

    private function get(string $url, ?string $cookie = null): ServerRequestInterface
    {
        $request = $this->factory->createServerRequest(RequestMethodInterface::METHOD_GET, $url);

        return $cookie === null ? $request : $request->withHeader('Cookie', $cookie);
    }

    private static function hashOf(string $accessToken): string
    {
        return rtrim(strtr(base64_encode(hash('sha256', $accessToken, true)), '+/', '-_'), '=');
    }

    private function explain(): string
    {
        return json_encode([$this->logger->lines, $this->provider->proofs], JSON_THROW_ON_ERROR);
    }
}
