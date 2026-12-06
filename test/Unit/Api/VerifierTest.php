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
use Clavia\Sdk\Api\Requirements;
use Clavia\Sdk\Api\TokenRefusal;
use Clavia\Sdk\Api\TokenRefused;
use Clavia\Sdk\Api\Verifier;
use Clavia\Sdk\Discovery;
use Clavia\Sdk\ErrorKind;
use Clavia\Sdk\InMemoryReplayCache;
use Clavia\Sdk\Issuer;
use Clavia\Sdk\IssuerProblem;
use Clavia\Sdk\IssuerUnavailable;
use Clavia\Sdk\ReplayCache;
use Clavia\Sdk\Test\Unit\Fake\FakeClock;
use Clavia\Sdk\Test\Unit\Fake\FakeHttpClient;
use Clavia\Sdk\Test\Unit\Fake\RecordingLogger;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use InvalidArgumentException;
use Jose\Component\KeyManagement\JWKFactory;
use Nyholm\Psr7\Factory\Psr17Factory;
use Override;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;

use function serialize;

final class VerifierTest extends TestCase
{
    private const string WELL_KNOWN = 'https://auth.example.com/.well-known/openid-configuration';
    private const string JWKS = 'https://auth.example.com/.well-known/jwks.json';
    private const string METADATA = 'https://reports.example.com/.well-known/oauth-protected-resource';

    private FakeHttpClient $http;
    private FakeClock $clock;
    private RecordingLogger $logger;
    private Psr17Factory $factory;
    private Tokens $tokens;
    private int $now;
    private ReplayCache $replays;

    #[Override]
    protected function setUp(): void
    {
        $this->http = new FakeHttpClient();
        $this->clock = new FakeClock();
        $this->logger = new RecordingLogger();
        $this->factory = new Psr17Factory();
        $this->tokens = Tokens::keys();
        $this->now = $this->clock->now()->getTimestamp();
        $this->replays = InMemoryReplayCache::forDevelopment($this->clock);
        $this->http->answer(
            self::WELL_KNOWN,
            $this->http->json(['issuer' => Tokens::ISSUER, 'jwks_uri' => self::JWKS]),
        );
        $this->http->answer(self::JWKS, $this->http->json($this->tokens->jwks()));
    }

    public function testAGoodJwtIsAccepted(): void
    {
        $token = $this->verifier()->verify($this->request($this->tokens->sign(Tokens::claims($this->now))));

        self::assertSame('user_1', $token->sub);
        self::assertSame('reports-app', $token->clientId);
        self::assertSame(['read:reports', 'write:reports'], $token->scopes);
        self::assertTrue($token->hasScope('read:reports'));
        self::assertSame($this->now - 60, $token->authTime);
        self::assertSame('urn:clavia:password', $token->acr);
        self::assertNull($token->jkt);
        self::assertSame($this->now + 300, $token->expiresAt);
        self::assertSame(CheckedBy::Jwt, $token->checkedBy);
        self::assertSame('jti-1', $token->claims['jti']);
    }

    public function testTheSchemeIsReadWithoutCase(): void
    {
        $jwt = $this->tokens->sign(Tokens::claims($this->now));

        self::assertSame('user_1', $this->verifier()->verify($this->request($jwt, 'bearer'))->sub);
    }

    public function testAnRsaKeyVerifiesItsOwnAlgorithm(): void
    {
        $jwt = $this->tokens->sign(Tokens::claims($this->now), $this->tokens->rsa, 'RS256');

        self::assertSame('user_1', $this->verifier()->verify($this->request($jwt))->sub);
    }

    public function testAKeyPublishedWithoutAlgVerifiesOnlyTheAlgorithmItsTypeImplies(): void
    {
        // With no alg on the key, nothing in the library stops a PS256 signature by an RSA key: the SDK does.
        $rsa = $this->tokens->withoutAlg($this->tokens->rsa);
        $this->http->answer(self::JWKS, $this->http->json(['keys' => [$rsa->toPublic()->all()]]));
        $verifier = $this->verifier();

        $ps256 = $this->tokens->sign(Tokens::claims($this->now), $rsa, 'PS256');
        $rs256 = $this->tokens->sign(Tokens::claims($this->now), $rsa, 'RS256');

        $refused = $this->refused($this->request($ps256), verifier: $verifier);
        self::assertSame(TokenRefusal::InvalidToken, $refused->reason);
        self::assertSame('user_1', $verifier->verify($this->request($rs256))->sub);
    }

    public function testATokenNamingNoKeyIsRefusedEvenWhenTheIssuerHasOne(): void
    {
        // OpenID Connect Core §10.1 lets an ID token leave out its kid; an access token (RFC 9068) always names it.
        $this->http->answer(self::JWKS, $this->http->json(['keys' => [$this->tokens->ec->toPublic()->all()]]));
        $jwt = $this->tokens->sign(Tokens::claims($this->now), header: ['kid' => null]);

        self::assertSame(TokenRefusal::InvalidToken, $this->refused($this->request($jwt))->reason);
    }

    public function testAClientActingAsItselfHasNoSubject(): void
    {
        $jwt = $this->tokens->sign(Tokens::claims($this->now, ['sub' => 'reports-app']));

        self::assertNull($this->verifier()->verify($this->request($jwt))->sub);
    }

    public function testNoHeaderIsABareChallenge(): void
    {
        $refused = $this->refused($this->factory->createServerRequest(RequestMethodInterface::METHOD_GET, '/'));

        self::assertSame(TokenRefusal::Missing, $refused->reason);
        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $refused->status());
        self::assertSame(
            'Bearer resource_metadata="' . self::METADATA . '", '
            . 'DPoP algs="ES256 Ed25519 EdDSA RS256", resource_metadata="' . self::METADATA . '"',
            $refused->challenge(),
        );
        $response = $refused->response($this->factory, $this->factory);
        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $response->getStatusCode());
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame('', (string) $response->getBody());
    }

    /** @return iterable<string, array{string}> */
    public static function otherSchemes(): iterable
    {
        yield 'Basic' => ['Basic cmVwb3J0czpzZWNyZXQ='];
        yield 'a word' => ['Bearertoken'];
    }

    #[DataProvider('otherSchemes')]
    public function testAnotherSchemeIsABareChallenge(string $authorization): void
    {
        $request = $this->factory->createServerRequest(RequestMethodInterface::METHOD_GET, '/')
            ->withHeader('Authorization', $authorization);

        self::assertSame(TokenRefusal::Missing, $this->refused($request)->reason);
    }

    public function testATokenInTheQueryOrTheBodyIsNeverRead(): void
    {
        $jwt = $this->tokens->sign(Tokens::claims($this->now));
        $request = $this->factory->createServerRequest(RequestMethodInterface::METHOD_POST, '/?access_token=' . $jwt)
            ->withQueryParams(['access_token' => $jwt])
            ->withParsedBody(['access_token' => $jwt]);

        self::assertSame(TokenRefusal::Missing, $this->refused($request)->reason);
    }

    /** @return iterable<string, array{list<string>}> */
    public static function unreadable(): iterable
    {
        yield 'no token' => [['Bearer']];
        yield 'two tokens' => [['Bearer abc def']];
        yield 'a character a token never holds' => [['Bearer abc"def']];
        yield 'two headers' => [['Bearer abc', 'Bearer def']];
    }

    /** @param list<string> $values */
    #[DataProvider('unreadable')]
    public function testCredentialsThatCannotBeReadAreABadRequest(array $values): void
    {
        $request = $this->factory->createServerRequest(RequestMethodInterface::METHOD_GET, '/')
            ->withHeader('Authorization', $values);

        $refused = $this->refused($request);

        self::assertSame(TokenRefusal::InvalidRequest, $refused->reason);
        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $refused->status());
    }

    /** @return iterable<string, array{callable(Tokens, int): string}> */
    public static function attacks(): iterable
    {
        yield 'alg: none' => [static fn (Tokens $t, int $now): string => Tokens::unsigned(Tokens::claims($now))];
        yield 'a header naming a shared secret over the issuer\'s kid' => [
            static fn (Tokens $t, int $now): string => $t->sign(
                Tokens::claims($now),
                (new JWKFactory())->oct(256, ['kid' => 'ec']),
                'HS256',
            ),
        ];
        yield 'a header naming another algorithm the key could verify' => [
            // The issuer's RSA key is for RS256; the same key signing PS256 is a valid signature, of the wrong kind.
            static fn (Tokens $t, int $now): string => $t->sign(Tokens::claims($now), $t->withoutAlg($t->rsa), 'PS256'),
        ];
        yield 'a foreign kid' => [
            static fn (Tokens $t, int $now): string => $t->sign(Tokens::claims($now), $t->foreign),
        ];
        yield 'the issuer\'s kid over a foreign key' => [
            static fn (Tokens $t, int $now): string => $t->sign(Tokens::claims($now), $t->foreign, header: [
                'kid' => 'ec',
            ]),
        ];
        yield 'typ JWT' => [
            static fn (Tokens $t, int $now): string => $t->sign(Tokens::claims($now), header: ['typ' => 'JWT']),
        ];
        yield 'no typ, as an ID token may come' => [
            static fn (Tokens $t, int $now): string => $t->sign(Tokens::claims($now), header: ['typ' => null]),
        ];
        yield 'an ID token\'s typ' => [
            static fn (Tokens $t, int $now): string => $t->sign(Tokens::claims($now), header: ['typ' => 'id+jwt']),
        ];
        yield 'a crit header' => [
            static fn (Tokens $t, int $now): string => $t->sign(Tokens::claims($now), header: ['crit' => ['exp']]),
        ];
        yield 'another issuer' => [
            static fn (Tokens $t, int $now): string => $t->sign(
                Tokens::claims($now, ['iss' => 'https://evil.example']),
            ),
        ];
        yield 'the issuer with a trailing slash' => [
            static fn (Tokens $t, int $now): string => $t->sign(Tokens::claims($now, ['iss' => Tokens::ISSUER . '/'])),
        ];
        yield 'another audience carrying the right scope' => [
            static fn (Tokens $t, int $now): string => $t->sign(Tokens::claims($now, [
                'aud' => 'https://billing.example.com',
                'scope' => 'read:reports',
            ])),
        ];
        yield 'no audience' => [
            static fn (Tokens $t, int $now): string => $t->sign(Tokens::claims($now, ['aud' => null])),
        ];
        yield 'expired beyond the leeway' => [
            static fn (Tokens $t, int $now): string => $t->sign(Tokens::claims($now, ['exp' => $now - 30])),
        ];
        yield 'no exp' => [
            static fn (Tokens $t, int $now): string => $t->sign(Tokens::claims($now, ['exp' => null])),
        ];
        yield 'not valid yet' => [
            static fn (Tokens $t, int $now): string => $t->sign(Tokens::claims($now, ['nbf' => $now + 31])),
        ];
        yield 'no client_id' => [
            static fn (Tokens $t, int $now): string => $t->sign(Tokens::claims($now, ['client_id' => null])),
        ];
        yield 'an opaque token, with no introspection' => [static fn (Tokens $t, int $now): string => 'opaque-token'];
        yield 'a JWT whose signature is cut' => [
            static fn (Tokens $t, int $now): string => $t->sign(Tokens::claims($now)) . 'x',
        ];
    }

    /** @param callable(Tokens, int): string $token */
    #[DataProvider('attacks')]
    public function testEachAttackIsAnInvalidToken(callable $token): void
    {
        $jwt = $token($this->tokens, $this->now);

        $refused = $this->refused($this->request($jwt), Requirements::scopes('read:reports'));

        self::assertSame(TokenRefusal::InvalidToken, $refused->reason);
        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $refused->status());
        self::assertSame(
            'Bearer error="invalid_token", resource_metadata="' . self::METADATA . '"',
            $refused->challenge(),
        );
        self::assertSame('{"error":"invalid_token"}', (string) $refused->response($this->factory, $this->factory)
            ->getBody());
        self::assertStringNotContainsString($jwt, $refused->getMessage());
        self::assertStringNotContainsString($jwt, serialize($this->logger->lines));
    }

    public function testAForeignKidFetchesTheKeysAgainAtMostOnceAMinute(): void
    {
        $verifier = $this->verifier();
        $verifier->verify($this->request($this->tokens->sign(Tokens::claims($this->now))));
        $this->clock->advance(60);
        $this->now += 60;

        for ($i = 0; $i < 20; ++$i) {
            $foreign = $this->tokens->sign(Tokens::claims($this->now), $this->tokens->foreign);
            $this->refused($this->request($foreign), verifier: $verifier);
        }

        self::assertSame(2, $this->http->sent(self::JWKS));
    }

    public function testAMediaTypeTypIsAnAccessTokenToo(): void
    {
        $jwt = $this->tokens->sign(Tokens::claims($this->now), header: ['typ' => 'application/AT+JWT']);

        self::assertSame('user_1', $this->verifier()->verify($this->request($jwt))->sub);
    }

    public function testAnAudienceListNamingTheApiIsAccepted(): void
    {
        $jwt = $this->tokens->sign(Tokens::claims($this->now, [
            'aud' => ['https://billing.example.com', Tokens::AUDIENCE],
        ]));

        self::assertSame('user_1', $this->verifier()->verify($this->request($jwt))->sub);
    }

    public function testExpiryHasTheLeeway(): void
    {
        $jwt = $this->tokens->sign(Tokens::claims($this->now, ['exp' => $this->now - 29, 'nbf' => $this->now + 29]));

        self::assertSame('user_1', $this->verifier()->verify($this->request($jwt))->sub);
        self::assertSame(
            TokenRefusal::InvalidToken,
            $this->refused($this->request($jwt), verifier: $this->verifier(leeway: 0))->reason,
        );
    }

    public function testAMissingScopeIsForbiddenAndNamed(): void
    {
        $jwt = $this->tokens->sign(Tokens::claims($this->now, ['scope' => 'read:reports']));

        $refused = $this->refused($this->request($jwt), Requirements::scopes('read:reports', 'export:reports'));

        self::assertSame(TokenRefusal::InsufficientScope, $refused->reason);
        self::assertSame(StatusCodeInterface::STATUS_FORBIDDEN, $refused->status());
        self::assertSame(
            'Bearer error="insufficient_scope", scope="read:reports export:reports", '
            . 'resource_metadata="' . self::METADATA . '"',
            $refused->challenge(),
        );
    }

    public function testTheScopesTheRouteRequiresPass(): void
    {
        $jwt = $this->tokens->sign(Tokens::claims($this->now));

        $token = $this->verifier()->verify($this->request($jwt), Requirements::scopes('write:reports', 'read:reports'));

        self::assertSame('user_1', $token->sub);
    }

    public function testALevelTheSignInDidNotReachIsAStepUp(): void
    {
        $jwt = $this->tokens->sign(Tokens::claims($this->now));

        $requirements = Requirements::none()->withAcr('urn:clavia:mfa', 'urn:clavia:passkey');

        $refused = $this->refused($this->request($jwt), $requirements);

        self::assertSame(TokenRefusal::InsufficientUserAuthentication, $refused->reason);
        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $refused->status());
        self::assertSame(
            'Bearer error="insufficient_user_authentication", acr_values="urn:clavia:mfa urn:clavia:passkey", '
            . 'resource_metadata="' . self::METADATA . '"',
            $refused->challenge(),
        );
    }

    public function testASignInTooLongAgoIsAStepUp(): void
    {
        $jwt = $this->tokens->sign(Tokens::claims($this->now));

        $refused = $this->refused($this->request($jwt), Requirements::none()->withMaxAge(59));

        self::assertSame(TokenRefusal::InsufficientUserAuthentication, $refused->reason);
        self::assertSame(
            'Bearer error="insufficient_user_authentication", max_age=59, resource_metadata="' . self::METADATA . '"',
            $refused->challenge(),
        );
        self::assertSame(
            'user_1',
            $this->verifier()->verify($this->request($jwt), Requirements::none()->withMaxAge(60))->sub,
        );
    }

    public function testAClientActingAsItselfIsSparedALevelAndARecentSignIn(): void
    {
        // It has no person to step up (clavia's docs/design/sdks.md §2, Step-up and machine tokens).
        $jwt = $this->tokens->sign(Tokens::claims($this->now, [
            'sub' => 'reports-app',
            'acr' => null,
            'auth_time' => null,
        ]));

        $token = $this->verifier()->verify(
            $this->request($jwt),
            Requirements::scopes('read:reports')->withAcr('urn:clavia:mfa')->withMaxAge(300),
        );

        self::assertTrue($token->machine);
        self::assertNull($token->sub);
    }

    public function testAMachineTokenIsStillHeldToItsScopes(): void
    {
        $jwt = $this->tokens->sign(Tokens::claims($this->now, ['sub' => 'reports-app', 'acr' => null]));

        $refused = $this->refused($this->request($jwt), Requirements::scopes('admin')->withAcr('urn:clavia:mfa'));

        self::assertSame(TokenRefusal::InsufficientScope, $refused->reason);
    }

    public function testAPersonsTokenIsNoMachine(): void
    {
        $token = $this->verifier()->verify($this->request($this->tokens->sign(Tokens::claims($this->now))));

        self::assertFalse($token->machine);
    }

    public function testNoAuthTimeFailsAMaxAge(): void
    {
        $jwt = $this->tokens->sign(Tokens::claims($this->now, ['auth_time' => null]));

        self::assertSame(
            TokenRefusal::InsufficientUserAuthentication,
            $this->refused($this->request($jwt), Requirements::none()->withMaxAge(3600))->reason,
        );
    }

    public function testTheLevelTheRouteRequiresPasses(): void
    {
        $jwt = $this->tokens->sign(Tokens::claims($this->now, ['acr' => 'urn:clavia:mfa']));

        $token = $this->verifier()->verify(
            $this->request($jwt),
            Requirements::scopes('read:reports')->withAcr('urn:clavia:mfa')->withMaxAge(300),
        );

        self::assertSame('urn:clavia:mfa', $token->acr);
    }

    public function testTheAudienceIsCheckedBeforeTheScope(): void
    {
        $jwt = $this->tokens->sign(Tokens::claims($this->now, ['aud' => 'https://billing.example.com', 'scope' => '']));

        self::assertSame(
            TokenRefusal::InvalidToken,
            $this->refused($this->request($jwt), Requirements::scopes('read:reports'))->reason,
        );
    }

    public function testAnIssuerThatCannotBeReachedIsUnavailableNotTheCallersFault(): void
    {
        $this->http->answer(self::JWKS, $this->http->raw('', status: StatusCodeInterface::STATUS_BAD_GATEWAY));
        $jwt = $this->tokens->sign(Tokens::claims($this->now));

        $refused = $this->refused($this->request($jwt));

        self::assertSame(TokenRefusal::Unavailable, $refused->reason);
        self::assertSame(StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE, $refused->status());
        self::assertNull($refused->challenge());
        self::assertInstanceOf(IssuerUnavailable::class, $refused->getPrevious());
        self::assertSame(IssuerProblem::UnexpectedStatus, $refused->getPrevious()->problem);
        $response = $refused->response($this->factory, $this->factory);
        self::assertFalse($response->hasHeader('WWW-Authenticate'));
        self::assertSame('', (string) $response->getBody());
    }

    public function testTheRefusalIsOneOfTheClosedSet(): void
    {
        $refused = $this->refused($this->factory->createServerRequest(RequestMethodInterface::METHOD_GET, '/'));

        self::assertSame(ErrorKind::TokenRefused, $refused->kind());
        self::assertSame('The request\'s credentials were refused: missing.', $refused->getMessage());
    }

    public function testTheResourceIsTheAudienceOnTheApisOrigin(): void
    {
        $verifier = new Verifier(
            $this->discovery(),
            'https://reports.example.com/v2/',
            'https://reports.example.com',
            $this->replays,
        );

        self::assertSame('https://reports.example.com/v2/', $verifier->resource());
        self::assertSame(
            'https://reports.example.com/.well-known/oauth-protected-resource/v2',
            $verifier->metadataUrl(),
        );
    }

    public function testAnAudienceThatIsNotTheApisUrlLeavesTheResourceToTheUrl(): void
    {
        $verifier = new Verifier($this->discovery(), 'urn:reports', 'https://api.example.com/reports', $this->replays);

        self::assertSame('https://api.example.com/reports', $verifier->resource());
        self::assertSame(
            'https://api.example.com/.well-known/oauth-protected-resource/reports',
            $verifier->metadataUrl(),
        );
        $foreign = new Verifier(
            $this->discovery(),
            'https://evil.example.com',
            'https://api.example.com/reports',
            $this->replays,
        );
        self::assertSame('https://api.example.com/reports', $foreign->resource());
        $quoted = new Verifier(
            $this->discovery(),
            'https://api.example.com/a"b',
            'https://api.example.com/reports',
            $this->replays,
        );
        self::assertSame('https://api.example.com/reports', $quoted->resource());
    }

    /** @return iterable<string, array{string, string, int}> */
    public static function badSettings(): iterable
    {
        yield 'no audience' => ['', 'https://reports.example.com', 30];
        yield 'a URL in plain http' => [Tokens::AUDIENCE, 'http://reports.example.com', 30];
        yield 'a URL with a query' => [Tokens::AUDIENCE, 'https://reports.example.com/?v=2', 30];
        yield 'a URL with a fragment' => [Tokens::AUDIENCE, 'https://reports.example.com/#v2', 30];
        yield 'a URL that would break the challenge' => [Tokens::AUDIENCE, 'https://reports.example.com/a"b', 30];
        yield 'a negative leeway' => [Tokens::AUDIENCE, 'https://reports.example.com', -1];
        yield 'a leeway over two minutes' => [Tokens::AUDIENCE, 'https://reports.example.com', 121];
    }

    #[DataProvider('badSettings')]
    public function testBadSettingsAreRefused(string $audience, string $url, int $leeway): void
    {
        $this->expectException(InvalidArgumentException::class);

        new Verifier($this->discovery(), $audience, $url, $this->replays, leeway: $leeway);
    }

    private function discovery(): Discovery
    {
        return new Discovery(
            Issuer::fromUrl(Tokens::ISSUER),
            $this->http,
            $this->factory,
            $this->factory,
            clock: $this->clock,
            logger: $this->logger,
        );
    }

    private function verifier(int $leeway = Verifier::DEFAULT_LEEWAY): Verifier
    {
        return new Verifier(
            $this->discovery(),
            Tokens::AUDIENCE,
            'https://reports.example.com',
            $this->replays,
            leeway: $leeway,
        );
    }

    private function request(string $token, string $scheme = 'Bearer'): ServerRequestInterface
    {
        return $this->factory->createServerRequest(RequestMethodInterface::METHOD_GET, 'https://reports.example.com/r')
            ->withHeader('Authorization', $scheme . ' ' . $token);
    }

    private function refused(
        ServerRequestInterface $request,
        ?Requirements $requirements = null,
        ?Verifier $verifier = null,
    ): TokenRefused {
        try {
            ($verifier ?? $this->verifier())->verify($request, $requirements);
        } catch (TokenRefused $refused) {
            return $refused;
        }
        self::fail('The token was accepted.');
    }
}
