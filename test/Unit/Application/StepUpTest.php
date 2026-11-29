<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit\Application;

use Clavia\Sdk\Api\ChallengeScheme;
use Clavia\Sdk\Api\TokenRefusal;
use Clavia\Sdk\Api\TokenRefused;
use Clavia\Sdk\Application\Authentication;
use Clavia\Sdk\Application\InMemoryAttemptStore;
use Clavia\Sdk\Application\Routes;
use Clavia\Sdk\Application\SessionKeys;
use Clavia\Sdk\Application\Settings;
use Clavia\Sdk\Application\StepUpRequired;
use Clavia\Sdk\ClaviaError;
use Clavia\Sdk\Discovery;
use Clavia\Sdk\ErrorKind;
use Clavia\Sdk\InMemoryReplayCache;
use Clavia\Sdk\Issuer;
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

use function array_filter;
use function array_key_last;
use function explode;
use function implode;
use function parse_str;
use function parse_url;
use function rawurlencode;
use function str_starts_with;

use const PHP_URL_QUERY;

/**
 * Step-up (RFC 9470, clavia's `docs/design/sdks.md` §2 _Step-up_, §5.5): `StepUpRequired` read from an API's
 * challenge, the sign-in that asks for the level (`acr_values` sent only when advertised, `max_age` and the ID
 * token's `auth_time`), and the new session replacing the one the browser had. The ports of `@clavia-auth/core`'s
 * `test/sign-in/step-up.test.ts`.
 */
final class StepUpTest extends TestCase
{
    private const string APP = 'https://app.example.test';
    private const string MFA = 'urn:example:acr:mfa';

    private FakeClock $clock;
    private FakeProvider $provider;
    private Psr17Factory $factory;
    private RecordingSessionStore $sessions;
    private Authentication $authentication;
    private Routes $routes;

    #[Override]
    protected function setUp(): void
    {
        $this->clock = new FakeClock();
        $this->provider = new FakeProvider($this->clock->now()->getTimestamp(), clock: $this->clock);
        $this->provider->discovery = ['acr_values_supported' => [self::MFA, 'urn:example:acr:password']];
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
                new RecordingLogger(),
            ),
            $this->sessions,
            InMemoryAttemptStore::forDevelopment($this->clock),
            InMemoryReplayCache::forDevelopment($this->clock),
            $this->factory,
            $this->factory,
        );
        $this->routes = new Routes($this->authentication);
    }

    private static function challenge(
        string $value,
        int $status = StatusCodeInterface::STATUS_UNAUTHORIZED,
    ): ResponseInterface {
        return (new Psr17Factory())->createResponse($status)->withHeader('WWW-Authenticate', $value);
    }

    private function get(string $url, ?string $cookie = null): ServerRequestInterface
    {
        $request = $this->factory->createServerRequest(RequestMethodInterface::METHOD_GET, $url);

        return $cookie === null ? $request : $request->withHeader('Cookie', $cookie);
    }

    /**
     * Signs in through `/auth/sign-in` with \$query, the browser bringing \$cookie (its session cookie) to the
     * callback too.
     *
     * @return array{done: ResponseInterface, cookie: string}
     */
    private function signIn(string $query = '', ?string $cookie = null): array
    {
        $started = $this->routes->handle($this->get(self::APP . '/auth/sign-in' . $query));
        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $started->getStatusCode());
        $attemptCookie = explode(';', $started->getHeader('Set-Cookie')[0] ?? '')[0];
        $callback = $this->provider->authorize($started->getHeaderLine('Location'));
        $done = $this->routes->handle($this->get(
            $callback,
            implode('; ', array_filter([$attemptCookie, $cookie], static fn (?string $value): bool => $value !== null)),
        ));
        $session = '';
        foreach ($done->getHeader('Set-Cookie') as $set) {
            if (str_starts_with($set, '__Host-clavia_session=')) {
                $session = explode(';', $set)[0];
            }
        }

        return ['done' => $done, 'cookie' => $session];
    }

    /** @return array<array-key, mixed> what the last authorization request asked for, pushed or in the URL */
    private function asked(): array
    {
        $pushed = $this->provider->requestsTo(FakeProvider::PAR);
        if ($pushed !== []) {
            return $pushed[array_key_last($pushed)]['form'];
        }

        return [];
    }

    private function signedIn(string $cookie): bool
    {
        return $this->authentication->session($this->get(self::APP . '/reports', $cookie)) !== null;
    }

    // StepUpRequired, from an API's answer.

    public function testItReadsTheAcrValuesAndMaxAgeOfAnInsufficientUserAuthenticationChallenge(): void
    {
        $stepUp = StepUpRequired::fromResponse(self::challenge(
            'Bearer error="insufficient_user_authentication", error_description="More", acr_values="'
                . self::MFA . ' urn:x", max_age=300',
        ));

        self::assertNotNull($stepUp);
        self::assertSame(self::MFA . ' urn:x', $stepUp->acrValues);
        self::assertSame(300, $stepUp->maxAge);
        self::assertInstanceOf(ClaviaError::class, $stepUp);
        self::assertSame(ErrorKind::StepUpRequired, $stepUp->kind());
        self::assertSame('The API asks for a stronger sign-in.', $stepUp->getMessage());
    }

    public function testItReadsItFromAmongSeveralChallengesAndFromADpopOne(): void
    {
        self::assertSame(self::MFA, StepUpRequired::fromResponse(self::challenge(
            'DPoP algs="ES256 PS256", Bearer realm="api", error="insufficient_user_authentication", acr_values="'
                . self::MFA . '"',
        ))?->acrValues);
        self::assertSame(self::MFA, StepUpRequired::fromResponse(self::challenge(
            'DPoP error="insufficient_user_authentication", acr_values="' . self::MFA . '", algs="ES256"',
        ))?->acrValues);
        self::assertSame(self::MFA, StepUpRequired::fromResponse(
            (new Psr17Factory())->createResponse(StatusCodeInterface::STATUS_UNAUTHORIZED)
                ->withHeader('WWW-Authenticate', [
                    'Basic realm="api"',
                    'Bearer error="insufficient_user_authentication", acr_values="' . self::MFA . '"',
                ]),
        )?->acrValues);
        // After a token68, with its padding; scheme and parameter names in any case, values as tokens.
        self::assertSame('mfa', StepUpRequired::fromResponse(self::challenge(
            'Basic YWxhZGRpbjpvcGVu==, BEARER ERROR=insufficient_user_authentication, ACR_VALUES=mfa',
        ))?->acrValues);
    }

    public function testItReadsAQuotedValueWithAnEscapedQuoteAndACommaAndAChallengeWithMaxAgeAlone(): void
    {
        self::assertSame('a"b,c', StepUpRequired::fromResponse(self::challenge(
            'Bearer error="insufficient_user_authentication", acr_values="a\\"b,c"',
        ))?->acrValues);

        $recent = StepUpRequired::fromResponse(self::challenge(
            'Bearer error="insufficient_user_authentication", max_age="60"',
        ));
        self::assertNotNull($recent);
        self::assertNull($recent->acrValues);
        self::assertSame(60, $recent->maxAge);
    }

    public function testAChallengeWithNeitherAcrValuesNorAMaxAgeIsStillAStepUp(): void
    {
        $stepUp = StepUpRequired::fromResponse(self::challenge(
            'Bearer error="insufficient_user_authentication", acr_values="", max_age=soon',
        ));

        self::assertNotNull($stepUp);
        self::assertNull($stepUp->acrValues);
        self::assertNull($stepUp->maxAge);
    }

    public function testItReadsTheChallengeTheSdksOwnApiSideWrites(): void
    {
        $refused = new TokenRefused(
            TokenRefusal::InsufficientUserAuthentication,
            ChallengeScheme::Both,
            'https://reports.example.com/.well-known/oauth-protected-resource',
            acrValues: [self::MFA, 'urn:example:acr:hardware'],
            maxAge: 600,
            algs: ['ES256'],
        );

        $stepUp = StepUpRequired::fromResponse($refused->response($this->factory, $this->factory));

        self::assertSame(self::MFA . ' urn:example:acr:hardware', $stepUp?->acrValues);
        self::assertSame(600, $stepUp?->maxAge);
    }

    /** @return iterable<string, array{string}> */
    public static function otherChallenges(): iterable
    {
        yield 'an expired token' => ['Bearer error="invalid_token", error_description="expired"'];
        yield 'a missing scope' => ['Bearer error="insufficient_scope", scope="read:reports"'];
        yield 'a bare challenge' => ['Bearer realm="api"'];
        yield 'another scheme' => ['Basic realm="api", error="insufficient_user_authentication"'];
        yield 'the error named in another parameter' => ['Bearer error_description="insufficient_user_authentication"'];
        yield 'an empty header' => [''];
    }

    #[DataProvider('otherChallenges')]
    public function testItIsNullForAnyOtherChallenge(string $challenge): void
    {
        self::assertNull(StepUpRequired::fromResponse(self::challenge($challenge)));
    }

    public function testItIsNullForAnAnswerThatIsNotA401OrHasNoChallenge(): void
    {
        self::assertNull(StepUpRequired::fromResponse(self::challenge(
            'Bearer error="insufficient_user_authentication"',
            StatusCodeInterface::STATUS_FORBIDDEN,
        )));
        self::assertNull(StepUpRequired::fromResponse(
            $this->factory->createResponse(StatusCodeInterface::STATUS_UNAUTHORIZED),
        ));
        self::assertNull(StepUpRequired::fromResponse($this->factory->createResponse()));
    }

    public function testItBuildsTheSignInPathThatAsksForTheLevelAndComesBack(): void
    {
        self::assertSame(
            '/auth/sign-in?acr_values=' . rawurlencode(self::MFA) . '&max_age=300&return_to=%2Freports%3Fx%3D1',
            StepUpRequired::of(self::MFA, 300)->signInPath('/reports?x=1'),
        );
        self::assertSame(
            '/account/sign-in?acr_values=' . rawurlencode(self::MFA) . '&return_to=%2F',
            StepUpRequired::of(self::MFA)->signInPath('/', '/account/'),
        );
        self::assertSame('/auth/sign-in?max_age=0&return_to=%2F', StepUpRequired::of(null, 0)->signInPath('/'));
    }

    /** @return iterable<string, array{string|null, int|null}> */
    public static function invalidStepUps(): iterable
    {
        yield 'empty acr_values' => ['', null];
        yield 'acr_values with a double space' => ['a  b', null];
        yield 'acr_values with a control character' => ["a\nb", null];
        yield 'a negative max_age' => [null, -1];
    }

    #[DataProvider('invalidStepUps')]
    public function testItRefusesAStepUpThatAsksForNothingValid(?string $acrValues, ?int $maxAge): void
    {
        $this->expectException(InvalidArgumentException::class);

        StepUpRequired::of($acrValues, $maxAge);
    }

    // The sign-in that asks for the level.

    public function testItAsksTheIssuerForTheLevelTheApiNamedAndHowRecentTheSignInMustBe(): void
    {
        $path = StepUpRequired::of(self::MFA, 0)->signInPath('/reports');

        $signedIn = $this->signIn(explode('/auth/sign-in', $path)[1]);

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $signedIn['done']->getStatusCode());
        self::assertSame(self::APP . '/reports', $signedIn['done']->getHeaderLine('Location'));
        self::assertSame(self::MFA, $this->asked()['acr_values'] ?? null);
        self::assertSame('0', $this->asked()['max_age'] ?? null);
    }

    public function testItPutsTheLevelInTheUrlWhenTheIssuerOffersNoPushedRequests(): void
    {
        $this->provider->par = false;

        $started = $this->routes->handle($this->get(
            self::APP . '/auth/sign-in?acr_values=' . rawurlencode(self::MFA) . '&max_age=60',
        ));

        parse_str((string) parse_url($started->getHeaderLine('Location'), PHP_URL_QUERY), $query);
        self::assertSame(self::MFA, $query['acr_values'] ?? null);
        self::assertSame('60', $query['max_age'] ?? null);
    }

    public function testItSendsNoLevelWhenNoneIsAskedFor(): void
    {
        $this->signIn();

        self::assertArrayNotHasKey('acr_values', $this->asked());
        self::assertArrayNotHasKey('max_age', $this->asked());
    }

    public function testItDropsAcrValuesTheIssuerDoesNotAdvertiseAndSignsInAsAskedOtherwise(): void
    {
        $signedIn = $this->signIn('?acr_values=' . rawurlencode(self::MFA . ' urn:not-offered'));

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $signedIn['done']->getStatusCode());
        self::assertArrayNotHasKey('acr_values', $this->asked());
    }

    public function testItDropsAcrValuesWhenTheIssuerAdvertisesNone(): void
    {
        $this->provider->discovery = [];

        $this->signIn('?acr_values=' . rawurlencode(self::MFA) . '&max_age=60');

        self::assertArrayNotHasKey('acr_values', $this->asked());
        self::assertSame('60', $this->asked()['max_age'] ?? null);
    }

    public function testItKeepsEveryAdvertisedValueInTheOrderAsked(): void
    {
        $this->signIn('?acr_values=' . rawurlencode('urn:example:acr:password  ' . self::MFA));

        self::assertSame('urn:example:acr:password ' . self::MFA, $this->asked()['acr_values'] ?? null);
    }

    /** @return iterable<string, array{string}> */
    public static function invalidMaxAges(): iterable
    {
        yield 'negative' => ['-1'];
        yield 'a fraction' => ['1.5'];
        yield 'a word' => ['soon'];
        yield 'ten digits' => ['9999999999'];
        yield 'empty' => [''];
    }

    #[DataProvider('invalidMaxAges')]
    public function testItRefusesAMaxAgeThatIsNotANumberOfSecondsAndStartsNothing(string $maxAge): void
    {
        $response = $this->routes->handle($this->get(self::APP . '/auth/sign-in?max_age=' . rawurlencode($maxAge)));

        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $response->getStatusCode());
        self::assertSame([], $response->getHeader('Set-Cookie'));
        self::assertSame([], $this->provider->requests);
    }

    public function testItRefusesAnIdTokenWhoseSignInIsOlderThanTheMaxAgeAskedFor(): void
    {
        $this->provider->idToken = ['claims' => ['auth_time' => $this->clock->now()->getTimestamp() - 3600]];

        $signedIn = $this->signIn('?max_age=60');

        self::assertSame(StatusCodeInterface::STATUS_BAD_GATEWAY, $signedIn['done']->getStatusCode());
        self::assertSame([], $this->sessions->created);
    }

    public function testItRefusesAnIdTokenWithNoAuthTimeWhenAMaxAgeWasAskedFor(): void
    {
        $this->provider->idToken = ['claims' => ['auth_time' => null]];

        $signedIn = $this->signIn('?max_age=60');

        self::assertSame(StatusCodeInterface::STATUS_BAD_GATEWAY, $signedIn['done']->getStatusCode());
    }

    public function testItTakesAnIdTokenAsRecentAsTheMaxAgeAskedForWithTheLeeway(): void
    {
        $this->provider->idToken = ['claims' => ['auth_time' => $this->clock->now()->getTimestamp() - 90]];

        $signedIn = $this->signIn('?max_age=60');

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $signedIn['done']->getStatusCode());
    }

    public function testWithoutAMaxAgeAnOldSignInIsTaken(): void
    {
        $this->provider->idToken = ['claims' => ['auth_time' => $this->clock->now()->getTimestamp() - 86_400]];

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $this->signIn()['done']->getStatusCode());
    }

    // The new session replaces the one the browser had.

    public function testTheNewSessionReplacesTheOneTheBrowserHad(): void
    {
        $before = $this->signIn();
        $elsewhere = $this->signIn();
        self::assertTrue($this->signedIn($before['cookie']));

        $after = $this->signIn('?acr_values=' . rawurlencode(self::MFA), $before['cookie']);

        self::assertNotSame($before['cookie'], $after['cookie']);
        self::assertFalse($this->signedIn($before['cookie']));
        self::assertTrue($this->signedIn($after['cookie']));
        self::assertTrue($this->signedIn($elsewhere['cookie']));
    }

    public function testARefusedSignInKeepsTheSessionTheBrowserHad(): void
    {
        $before = $this->signIn();
        $this->provider->idToken = ['claims' => ['aud' => 'another-client']];

        $after = $this->signIn('?acr_values=' . rawurlencode(self::MFA), $before['cookie']);

        self::assertSame(StatusCodeInterface::STATUS_BAD_GATEWAY, $after['done']->getStatusCode());
        self::assertTrue($this->signedIn($before['cookie']));
    }
}
