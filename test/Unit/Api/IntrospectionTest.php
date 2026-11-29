<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit\Api;

use Clavia\Sdk\Api\AccessToken;
use Clavia\Sdk\Api\CheckedBy;
use Clavia\Sdk\Api\Introspection;
use Clavia\Sdk\Api\Requirements;
use Clavia\Sdk\Api\TokenRefusal;
use Clavia\Sdk\Api\TokenRefused;
use Clavia\Sdk\Api\Verifier;
use Clavia\Sdk\ClientAuthentication;
use Clavia\Sdk\Discovery;
use Clavia\Sdk\InMemoryReplayCache;
use Clavia\Sdk\Issuer;
use Clavia\Sdk\Test\Unit\Fake\ArrayCache;
use Clavia\Sdk\Test\Unit\Fake\FakeClock;
use Clavia\Sdk\Test\Unit\Fake\FakeHttpClient;
use Clavia\Sdk\Test\Unit\Fake\RecordingLogger;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use InvalidArgumentException;
use Nyholm\Psr7\Factory\Psr17Factory;
use Override;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;
use Psr\SimpleCache\CacheInterface;

use function base64_encode;
use function is_array;
use function parse_str;
use function print_r;
use function serialize;
use function var_export;

final class IntrospectionTest extends TestCase
{
    private const string WELL_KNOWN = 'https://auth.example.com/.well-known/openid-configuration';
    private const string JWKS = 'https://auth.example.com/.well-known/jwks.json';
    private const string ENDPOINT = 'https://auth.example.com/oauth2/introspect';
    private const string TOKEN = 'opaque-token-value';
    private const string SECRET = 's3cr:t&secret';

    private FakeHttpClient $http;
    private FakeClock $clock;
    private RecordingLogger $logger;
    private Psr17Factory $factory;
    private int $now;

    #[Override]
    protected function setUp(): void
    {
        $this->http = new FakeHttpClient();
        $this->clock = new FakeClock();
        $this->logger = new RecordingLogger();
        $this->factory = new Psr17Factory();
        $this->now = $this->clock->now()->getTimestamp();
        $this->http->answer(self::WELL_KNOWN, $this->http->json([
            'issuer' => Tokens::ISSUER,
            'jwks_uri' => self::JWKS,
            'introspection_endpoint' => self::ENDPOINT,
        ]));
        $this->http->answer(self::JWKS, $this->http->json(Tokens::keys()->jwks()));
    }

    public function testAnOpaqueTokenIsAskedOfTheIssuer(): void
    {
        $this->http->answer(self::ENDPOINT, $this->http->json($this->active()));

        $token = $this->verify();

        self::assertSame('user_1', $token->sub);
        self::assertSame(CheckedBy::Introspection, $token->checkedBy);
        $request = $this->http->requests[1];
        self::assertSame(RequestMethodInterface::METHOD_POST, $request->getMethod());
        self::assertSame(self::ENDPOINT, (string) $request->getUri());
        self::assertSame('application/x-www-form-urlencoded', $request->getHeaderLine('Content-Type'));
        self::assertSame(
            'Basic ' . base64_encode('reports-api:s3cr%3At%26secret'),
            $request->getHeaderLine('Authorization'),
        );
        parse_str((string) $request->getBody(), $form);
        self::assertSame(['token' => self::TOKEN, 'token_type_hint' => 'access_token'], $form);
    }

    public function testTheSecretCanBePosted(): void
    {
        $this->http->answer(self::ENDPOINT, $this->http->json($this->active()));
        $introspection = Introspection::asClient('reports-api', self::SECRET, ClientAuthentication::ClientSecretPost);

        $this->verify($introspection);

        $request = $this->http->requests[1];
        self::assertFalse($request->hasHeader('Authorization'));
        parse_str((string) $request->getBody(), $form);
        self::assertSame([
            'token' => self::TOKEN,
            'token_type_hint' => 'access_token',
            'client_id' => 'reports-api',
            'client_secret' => self::SECRET,
        ], $form);
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function refusedAnswers(): iterable
    {
        yield 'inactive' => [['active' => false]];
        yield 'active as a string' => [['active' => 'true'] + self::answer()];
        yield 'another issuer' => [['iss' => 'https://evil.example'] + self::answer()];
        yield 'another audience' => [['aud' => 'https://billing.example.com'] + self::answer()];
        yield 'no audience' => [['aud' => null] + self::answer()];
        yield 'expired' => [['exp' => 0] + self::answer()];
        yield 'bound to a key' => [['cnf' => ['jkt' => 'abc']] + self::answer()];
        yield 'a refresh token' => [['token_type' => 'refresh_token'] + self::answer()];
        yield 'an ID token' => [['token_type' => 'urn:ietf:params:oauth:token-type:id_token'] + self::answer()];
    }

    /** @param array<string, mixed> $answer */
    #[DataProvider('refusedAnswers')]
    public function testAnAnswerThatDoesNotHoldIsAnInvalidToken(array $answer): void
    {
        if (($answer['exp'] ?? null) === 0) {
            $answer['exp'] = $this->now - 30;
        }
        $this->http->answer(self::ENDPOINT, $this->http->json($answer));

        self::assertSame(TokenRefusal::InvalidToken, $this->refused()->reason);
    }

    public function testAMachineTokenByIntrospectionIsSparedALevel(): void
    {
        $this->http->answer(self::ENDPOINT, $this->http->json(['sub' => 'reports-app'] + $this->active()));

        $token = $this->verifier()->verify(
            $this->request(),
            Requirements::scopes('read:reports')->withAcr('urn:clavia:mfa')->withMaxAge(300),
        );

        self::assertTrue($token->machine);
    }

    public function testATokenWithNoSubIsHeldToALevel(): void
    {
        // Its absence proves no machine: RFC 7662 makes sub optional.
        $answer = $this->active();
        unset($answer['sub']);
        $this->http->answer(self::ENDPOINT, $this->http->json($answer));
        $verifier = $this->verifier();

        self::assertFalse($verifier->verify($this->request())->machine);
        foreach ([Requirements::none()->withAcr('urn:clavia:mfa'), Requirements::none()->withMaxAge(300)] as $route) {
            try {
                $verifier->verify($this->request(), $route);
                self::fail('A token with no sub was spared a level.');
            } catch (TokenRefused $refused) {
                self::assertSame(TokenRefusal::InsufficientUserAuthentication, $refused->reason);
            }
        }
    }

    public function testNothingIsKeptUnlessAsked(): void
    {
        $this->http->answer(self::ENDPOINT, $this->http->json($this->active()));
        $verifier = $this->verifier(Introspection::asClient('reports-api', self::SECRET));

        $verifier->verify($this->request());
        $verifier->verify($this->request());

        self::assertSame(2, $this->http->sent(self::ENDPOINT));
    }

    public function testAnActiveAnswerIsKeptForCacheFor(): void
    {
        $this->http->answer(self::ENDPOINT, $this->http->json($this->active()));
        $cache = new ArrayCache();
        $introspection = Introspection::asClient('reports-api', self::SECRET)->cachedFor(30);

        $this->verifier($introspection, $cache)->verify($this->request());
        $this->clock->advance(29);
        self::assertSame(CheckedBy::Introspection, $this->verifier($introspection, $cache)->verify($this->request())
            ->checkedBy);
        self::assertSame(1, $this->http->sent(self::ENDPOINT));

        $this->clock->advance(1);
        $this->verifier($introspection, $cache)->verify($this->request());
        self::assertSame(2, $this->http->sent(self::ENDPOINT));
    }

    public function testAnAnswerKeptForOneApiIsNeverTakenByAnotherSharingTheCache(): void
    {
        // The reports API caches an answer for its token; the billing API, on the same issuer and the same cache,
        // is sent that token: it is not for billing, and a cache hit must not say otherwise.
        $this->http->answer(self::ENDPOINT, $this->http->json($this->active()));
        $cache = new ArrayCache();
        $introspection = Introspection::asClient('reports-api', self::SECRET)->cachedFor(60);
        $this->verifier($introspection, $cache)->verify($this->request());

        $billing = $this->verifier(
            Introspection::asClient('billing-api', self::SECRET)->cachedFor(60),
            $cache,
            'https://billing.example.com',
        );

        self::assertSame(TokenRefusal::InvalidToken, $this->refusedBy($billing)->reason);
        self::assertSame(2, $this->http->sent(self::ENDPOINT));
    }

    public function testACachedAnswerIsHeldToTheSameChecks(): void
    {
        $this->http->answer(self::ENDPOINT, $this->http->json($this->active()));
        $cache = new ArrayCache();
        $introspection = Introspection::asClient('reports-api', self::SECRET)->cachedFor(60);
        $this->verifier($introspection, $cache)->verify($this->request());
        /** @var mixed $value */
        foreach ($cache->values as $name => $value) {
            if (is_array($value) && isset($value['claims'])) {
                $cache->values[$name] = ['claims' => ['aud' => 'https://billing.example.com'] + $this->active()]
                    + $value;
            }
        }

        $this->refusedBy($this->verifier($introspection, $cache));
        self::assertSame(1, $this->http->sent(self::ENDPOINT));
    }

    public function testAnAnswerIsNeverKeptPastTheTokensExpiry(): void
    {
        $this->http->answer(self::ENDPOINT, $this->http->json(['exp' => $this->now + 10] + $this->active()));
        $verifier = $this->verifier(Introspection::asClient('reports-api', self::SECRET)->cachedFor(60));

        $verifier->verify($this->request());
        $this->clock->advance(9);
        $verifier->verify($this->request());
        self::assertSame(1, $this->http->sent(self::ENDPOINT));

        $this->clock->advance(1);
        $verifier->verify($this->request());
        self::assertSame(2, $this->http->sent(self::ENDPOINT));
    }

    public function testAnInactiveAnswerIsNeverKept(): void
    {
        $this->http->answer(self::ENDPOINT, $this->http->json(['active' => false]));
        $verifier = $this->verifier(Introspection::asClient('reports-api', self::SECRET)->cachedFor(60));

        $this->refusedBy($verifier);
        $this->refusedBy($verifier);

        self::assertSame(2, $this->http->sent(self::ENDPOINT));
    }

    public function testEveryTokenCanBeIntrospectedJwtsIncluded(): void
    {
        $jwt = Tokens::keys()->sign(Tokens::claims($this->now));
        $this->http->answer(self::ENDPOINT, $this->http->json($this->active()));
        $verifier = $this->verifier(Introspection::asClient('reports-api', self::SECRET)->forEveryToken());

        $token = $verifier->verify($this->request($jwt));

        self::assertSame(CheckedBy::Introspection, $token->checkedBy);
        self::assertSame(0, $this->http->sent(self::JWKS));
    }

    public function testAJwtIsVerifiedHereByDefault(): void
    {
        $jwt = Tokens::keys()->sign(Tokens::claims($this->now));

        $token = $this->verifier(Introspection::asClient('reports-api', self::SECRET))->verify($this->request($jwt));

        self::assertSame(CheckedBy::Jwt, $token->checkedBy);
        self::assertSame(0, $this->http->sent(self::ENDPOINT));
    }

    public function testAnIssuerWithoutAnIntrospectionEndpointIsUnavailable(): void
    {
        $this->http->answer(
            self::WELL_KNOWN,
            $this->http->json(['issuer' => Tokens::ISSUER, 'jwks_uri' => self::JWKS]),
        );

        self::assertSame(TokenRefusal::Unavailable, $this->refused()->reason);
        self::assertSame('introspection_endpoint', $this->logger->lines[0]['context']['endpoint']);
    }

    public function testARefusedClientIsUnavailableAndLogsNoSecret(): void
    {
        $this->http->answer(self::ENDPOINT, $this->http->json(
            ['error' => 'invalid_client'],
            status: StatusCodeInterface::STATUS_UNAUTHORIZED,
        ));

        $refused = $this->refused();

        self::assertSame(TokenRefusal::Unavailable, $refused->reason);
        self::assertSame(StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE, $refused->status());
        self::assertSame([
            'endpoint' => 'introspection_endpoint',
            'problem' => 'unexpected_status',
            'status' => StatusCodeInterface::STATUS_UNAUTHORIZED,
            'code' => 'invalid_client',
        ], $this->logger->lines[0]['context']);
        self::assertStringNotContainsString(self::SECRET, serialize($this->logger->lines));
        self::assertStringNotContainsString(self::TOKEN, serialize($this->logger->lines));
        self::assertStringNotContainsString(self::TOKEN, $refused->getMessage());
    }

    public function testTheSecretIsNeverShown(): void
    {
        $introspection = Introspection::asClient('reports-api', self::SECRET);

        self::assertStringNotContainsString(self::SECRET, print_r($introspection, true));
        self::assertStringContainsString('reports-api', print_r($introspection, true));
        self::assertStringNotContainsString('s3cr', var_export($introspection->__debugInfo(), true));
    }

    /** @return iterable<string, array{callable(): Introspection}> */
    public static function badSettings(): iterable
    {
        yield 'no client id' => [static fn (): Introspection => Introspection::asClient('', 'secret')];
        yield 'no secret' => [static fn (): Introspection => Introspection::asClient('reports-api', '')];
        yield 'kept for a negative time' => [
            static fn (): Introspection => Introspection::asClient('reports-api', 'secret')->cachedFor(-1),
        ];
        yield 'kept over a minute' => [
            static fn (): Introspection => Introspection::asClient('reports-api', 'secret')->cachedFor(61),
        ];
    }

    /** @param callable(): Introspection $settings */
    #[DataProvider('badSettings')]
    public function testBadSettingsAreRefused(callable $settings): void
    {
        $this->expectException(InvalidArgumentException::class);

        $settings();
    }

    /** @return array<string, mixed> */
    private static function answer(): array
    {
        return [
            'active' => true,
            'iss' => Tokens::ISSUER,
            'aud' => Tokens::AUDIENCE,
            'sub' => 'user_1',
            'client_id' => 'reports-app',
            'scope' => 'read:reports',
            'token_type' => 'Bearer',
        ];
    }

    /** @return array<string, mixed> */
    private function active(): array
    {
        return ['exp' => $this->now + 300] + self::answer();
    }

    private function verifier(
        ?Introspection $introspection = null,
        ?CacheInterface $cache = null,
        string $audience = Tokens::AUDIENCE,
    ): Verifier {
        return new Verifier(
            new Discovery(
                Issuer::fromUrl(Tokens::ISSUER),
                $this->http,
                $this->factory,
                $this->factory,
                $cache,
                $this->clock,
                $this->logger,
            ),
            $audience,
            $audience,
            InMemoryReplayCache::forDevelopment($this->clock),
            $introspection ?? Introspection::asClient('reports-api', self::SECRET),
        );
    }

    private function request(string $token = self::TOKEN): ServerRequestInterface
    {
        return $this->factory->createServerRequest(RequestMethodInterface::METHOD_GET, 'https://reports.example.com/')
            ->withHeader('Authorization', 'Bearer ' . $token);
    }

    private function verify(?Introspection $introspection = null): AccessToken
    {
        return $this->verifier($introspection)->verify($this->request());
    }

    private function refused(): TokenRefused
    {
        return $this->refusedBy($this->verifier());
    }

    private function refusedBy(Verifier $verifier): TokenRefused
    {
        try {
            $verifier->verify($this->request());
        } catch (TokenRefused $refused) {
            return $refused;
        }
        self::fail('The token was accepted.');
    }
}
