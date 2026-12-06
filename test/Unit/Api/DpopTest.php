<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit\Api;

use Clavia\Sdk\Api\ChallengeScheme;
use Clavia\Sdk\Api\Introspection;
use Clavia\Sdk\Api\Requirements;
use Clavia\Sdk\Api\TokenRefusal;
use Clavia\Sdk\Api\TokenRefused;
use Clavia\Sdk\Api\Verifier;
use Clavia\Sdk\Discovery;
use Clavia\Sdk\InMemoryReplayCache;
use Clavia\Sdk\Issuer;
use Clavia\Sdk\ReplayCache;
use Clavia\Sdk\Test\Unit\Fake\FakeClock;
use Clavia\Sdk\Test\Unit\Fake\FakeHttpClient;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Jose\Component\Core\JWK;
use Nyholm\Psr7\Factory\Psr17Factory;
use Override;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;
use RuntimeException;

/** The DPoP binding (RFC 9449 §7), checked as Clavia checks proofs to its own resources. */
final class DpopTest extends TestCase
{
    private const string JWKS = 'https://auth.example.com/.well-known/jwks.json';
    private const string INTROSPECT = 'https://auth.example.com/oauth2/introspect';
    private const string METADATA = 'https://reports.example.com/.well-known/oauth-protected-resource';
    private const string URL = 'https://reports.example.com/reports';

    private FakeHttpClient $http;
    private FakeClock $clock;
    private Psr17Factory $factory;
    private Tokens $tokens;
    private ReplayCache $replays;
    private int $now;

    #[Override]
    protected function setUp(): void
    {
        $this->http = new FakeHttpClient();
        $this->clock = new FakeClock();
        $this->factory = new Psr17Factory();
        $this->tokens = Tokens::keys();
        $this->replays = InMemoryReplayCache::forDevelopment($this->clock);
        $this->now = $this->clock->now()->getTimestamp();
        $this->http->answer(
            'https://auth.example.com/.well-known/openid-configuration',
            $this->http->json([
                'issuer' => Tokens::ISSUER,
                'jwks_uri' => self::JWKS,
                'introspection_endpoint' => self::INTROSPECT,
            ]),
        );
        $this->http->answer(self::JWKS, $this->http->json($this->tokens->jwks()));
    }

    public function testABoundTokenWithItsProofIsAccepted(): void
    {
        $token = $this->bound();

        $accepted = $this->verifier()->verify($this->dpop($token, $this->tokens->proof($token, $this->now)));

        self::assertSame(Tokens::jkt($this->tokens->client), $accepted->jkt);
        self::assertSame('user_1', $accepted->sub);
    }

    /** @return iterable<string, array{string, string}> */
    public static function algorithms(): iterable
    {
        yield 'ES256' => ['client', 'ES256'];
        yield 'Ed25519' => ['edClient', 'Ed25519'];
        yield 'EdDSA' => ['edClient', 'EdDSA'];
        yield 'RS256' => ['rsaClient', 'RS256'];
    }

    #[DataProvider('algorithms')]
    public function testEachAlgorithmOfTheListIsAccepted(string $key, string $alg): void
    {
        $jwk = match ($key) {
            'edClient' => $this->tokens->edClient,
            'rsaClient' => $this->tokens->rsaClient,
            default => $this->tokens->client,
        };
        $token = $this->bound($jwk);

        $proof = $this->tokens->proof($token, $this->now, $jwk, $alg);

        $accepted = $this->verifier()->verify($this->dpop($token, $proof));

        self::assertSame(Tokens::jkt($jwk), $accepted->jkt);
    }

    public function testAnIntrospectedTokensBindingIsChecked(): void
    {
        $this->http->answer(self::INTROSPECT, $this->http->json([
            'active' => true,
            'iss' => Tokens::ISSUER,
            'aud' => Tokens::AUDIENCE,
            'sub' => 'user_1',
            'scope' => 'read:reports',
            'token_type' => 'DPoP',
            'cnf' => ['jkt' => Tokens::jkt($this->tokens->client)],
        ]));
        $verifier = $this->verifier(Introspection::asClient('reports-api', 'secret'));

        $good = $verifier->verify($this->dpop('opaque', $this->tokens->proof('opaque', $this->now)));
        $foreign = $this->tokens->proof('opaque', $this->now, $this->tokens->edClient, 'EdDSA');

        self::assertSame(Tokens::jkt($this->tokens->client), $good->jkt);
        self::assertSame(
            TokenRefusal::InvalidDpopProof,
            $this->refused($this->dpop('opaque', $foreign), $verifier)->reason,
        );
    }

    public function testTheUrlIsComparedNormalised(): void
    {
        $token = $this->bound();
        $proof = $this->tokens->proof($token, $this->now, claims: [
            'htu' => 'HTTPS://Reports.Example.COM:443/r%65ports?x=1',
        ]);

        self::assertSame('user_1', $this->verifier()->verify($this->dpop($token, $proof))->sub);
    }

    public function testTheUrlIsTheConfiguredOneNeverTheHost(): void
    {
        // The request says it was sent to evil.example: the proof must still name the API's own URL.
        $token = $this->bound();
        $fromHost = $this->tokens->proof($token, $this->now, claims: ['htu' => 'https://evil.example/reports']);
        $request = fn (string $proof): ServerRequestInterface => $this
            ->dpop($token, $proof, uri: 'https://evil.example/reports')
            ->withHeader('Host', 'evil.example');

        self::assertSame(TokenRefusal::InvalidDpopProof, $this->refused($request($fromHost))->reason);
        self::assertSame('user_1', $this->verifier()->verify($request($this->tokens->proof($token, $this->now)))->sub);
    }

    /**
     * Each bad proof, and the key the token is bound to: the proof's own, so that the check named is the one that
     * refuses it, not the thumbprint's.
     *
     * @return iterable<string, array{string, callable(Tokens, string, int): string}>
     */
    public static function badProofs(): iterable
    {
        yield 'typ JWT' => ['client', static fn (Tokens $t, string $at, int $now): string => $t->proof(
            $at,
            $now,
            header: ['typ' => 'JWT'],
        )];
        yield 'a shared secret' => ['secretClient', static fn (Tokens $t, string $at, int $now): string => $t->proof(
            $at,
            $now,
            $t->secretClient,
            'HS256',
        )];
        yield 'PS256' => ['rsaClient', static fn (Tokens $t, string $at, int $now): string => $t->proof(
            $at,
            $now,
            $t->rsaClient,
            'PS256',
        )];
        yield 'RS256 with a 1024-bit key' => ['weakClient', static fn (Tokens $t, string $at, int $now): string => $t
            ->proof($at, $now, $t->weakClient, 'RS256')];
        yield 'ES384, not in the list' => ['p384Client', static fn (Tokens $t, string $at, int $now): string => $t
            ->proof($at, $now, $t->p384Client, 'ES384')];
        yield 'a private member in its jwk' => ['client', static fn (Tokens $t, string $at, int $now): string => $t
            ->proof($at, $now, header: ['jwk' => $t->client->all()])];
        yield 'a crit header' => ['client', static fn (Tokens $t, string $at, int $now): string => $t->proof(
            $at,
            $now,
            header: ['crit' => ['htu']],
        )];
        yield 'another method' => ['client', static fn (Tokens $t, string $at, int $now): string => $t->proof(
            $at,
            $now,
            claims: ['htm' => 'POST'],
        )];
        yield 'another URL' => ['client', static fn (Tokens $t, string $at, int $now): string => $t->proof(
            $at,
            $now,
            claims: ['htu' => 'https://reports.example.com/exports'],
        )];
        yield 'another port' => ['client', static fn (Tokens $t, string $at, int $now): string => $t->proof(
            $at,
            $now,
            claims: ['htu' => 'https://reports.example.com:8443/reports'],
        )];
        yield 'plain http' => ['client', static fn (Tokens $t, string $at, int $now): string => $t->proof(
            $at,
            $now,
            claims: ['htu' => 'http://reports.example.com/reports'],
        )];
        yield 'made a minute and a second ago' => ['client', static fn (Tokens $t, string $at, int $now): string => $t
            ->proof($at, $now, claims: ['iat' => $now - 61])];
        yield 'made six seconds from now' => ['client', static fn (Tokens $t, string $at, int $now): string => $t
            ->proof($at, $now, claims: ['iat' => $now + 6])];
        yield 'another token\'s hash' => ['client', static fn (Tokens $t, string $at, int $now): string => $t
            ->proof('another-token', $now)];
        yield 'no ath' => ['client', static fn (Tokens $t, string $at, int $now): string => $t->proof(
            $at,
            $now,
            claims: ['ath' => null],
        )];
        yield 'no jti' => ['client', static fn (Tokens $t, string $at, int $now): string => $t->proof(
            $at,
            $now,
            claims: ['jti' => null],
        )];
        yield 'Ed25519 with a P-256 key' => ['client', static fn (Tokens $t, string $at, int $now): string => $t
            ->proof($at, $now, $t->edClient, 'Ed25519', header: ['jwk' => $t->client->toPublic()->all()])];
        yield 'EdDSA with a P-256 key' => ['client', static fn (Tokens $t, string $at, int $now): string => $t
            ->proof($at, $now, $t->edClient, 'EdDSA', header: ['jwk' => $t->client->toPublic()->all()])];
        yield 'Ed25519 with an X25519 key' => ['x25519Client', static fn (Tokens $t, string $at, int $now): string => $t
            ->proof($at, $now, $t->edClient, 'Ed25519', header: ['jwk' => $t->x25519Client->toPublic()->all()])];
        yield 'EdDSA with an X25519 key' => ['x25519Client', static fn (Tokens $t, string $at, int $now): string => $t
            ->proof($at, $now, $t->edClient, 'EdDSA', header: ['jwk' => $t->x25519Client->toPublic()->all()])];
        yield 'EdDSA with an Ed448 key' => ['ed448Client', static fn (Tokens $t, string $at, int $now): string => $t
            ->proof($at, $now, $t->edClient, 'EdDSA', header: ['jwk' => $t->ed448Client->toPublic()->all()])];
        yield 'Ed25519 with a key for EdDSA' => ['edClient', static fn (Tokens $t, string $at, int $now): string => $t
            ->proof($at, $now, $t->edClient, 'Ed25519', header: ['jwk' => self::forAlg($t->edClient, 'EdDSA')])];
        yield 'EdDSA with a key for Ed25519' => ['edClient', static fn (Tokens $t, string $at, int $now): string => $t
            ->proof($at, $now, $t->edClient, 'EdDSA', header: ['jwk' => self::forAlg($t->edClient, 'Ed25519')])];
        yield 'a key the token is not bound to' => ['client', static fn (Tokens $t, string $at, int $now): string => $t
            ->proof($at, $now, $t->edClient, 'EdDSA')];
        yield 'a broken signature' => ['client', static fn (Tokens $t, string $at, int $now): string => $t
            ->proof($at, $now) . 'A'];
        yield 'not a JWT' => ['client', static fn (Tokens $t, string $at, int $now): string => 'not-a-proof'];
    }

    /** @param callable(Tokens, string, int): string $proof */
    #[DataProvider('badProofs')]
    public function testEachBadProofIsRefused(string $boundTo, callable $proof): void
    {
        $token = $this->bound($this->key($boundTo));

        $refused = $this->refused($this->dpop($token, $proof($this->tokens, $token, $this->now)));

        self::assertSame(TokenRefusal::InvalidDpopProof, $refused->reason);
        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $refused->status());
        self::assertSame(
            'DPoP error="invalid_dpop_proof", algs="ES256 Ed25519 EdDSA RS256", resource_metadata="'
            . self::METADATA . '"',
            $refused->challenge(),
        );
    }

    public function testATokenIsUsedUnderEitherEdwardsNameWithTheSameKey(): void
    {
        // RFC 9864 §5: the key is the same under Ed25519 and EdDSA, and its thumbprint, over crv, kty and x alone
        // (RFC 8037 §2), is what the token is bound to: a client that renames its algorithm keeps its tokens.
        $token = $this->bound($this->tokens->edClient);
        $jkt = Tokens::jkt($this->tokens->edClient);

        foreach (['Ed25519', 'EdDSA', 'Ed25519'] as $alg) {
            $proof = $this->tokens->proof($token, $this->now, $this->tokens->edClient, $alg);

            self::assertSame($jkt, $this->verifier()->verify($this->dpop($token, $proof))->jkt, $alg);
        }
    }

    /** @return iterable<string, array{string}> */
    public static function edwardsNames(): iterable
    {
        yield 'Ed25519' => ['Ed25519'];
        yield 'EdDSA' => ['EdDSA'];
    }

    #[DataProvider('edwardsNames')]
    public function testAKeyNamingItsOwnAlgorithmIsAcceptedForIt(string $alg): void
    {
        $token = $this->bound($this->tokens->edClient);
        $proof = $this->tokens->proof(
            $token,
            $this->now,
            $this->tokens->edClient,
            $alg,
            header: ['jwk' => self::forAlg($this->tokens->edClient, $alg)],
        );

        self::assertSame(
            Tokens::jkt($this->tokens->edClient),
            $this->verifier()->verify($this->dpop($token, $proof))->jkt,
        );
    }

    public function testTheProofsAgeHasItsBounds(): void
    {
        $token = $this->bound();
        $verifier = $this->verifier();

        $old = $this->tokens->proof($token, $this->now, claims: ['iat' => $this->now - 60]);
        $ahead = $this->tokens->proof($token, $this->now, claims: ['iat' => $this->now + 5]);

        self::assertSame('user_1', $verifier->verify($this->dpop($token, $old))->sub);
        self::assertSame('user_1', $verifier->verify($this->dpop($token, $ahead))->sub);
    }

    /** @return iterable<string, array{string}> */
    public static function proofHeaders(): iterable
    {
        yield 'none' => ['none'];
        yield 'two good ones' => ['two'];
        yield 'two good ones in one header' => ['joined'];
        yield 'an empty one' => ['empty'];
    }

    #[DataProvider('proofHeaders')]
    public function testExactlyOneProofHeaderIsRead(string $headers): void
    {
        $token = $this->bound();
        $one = $this->tokens->proof($token, $this->now);
        $two = $this->tokens->proof($token, $this->now);
        $request = $this->dpop($token, null);
        $request = match ($headers) {
            'two' => $request->withHeader('DPoP', [$one, $two]),
            'joined' => $request->withHeader('DPoP', $one . ', ' . $two),
            'empty' => $request->withHeader('DPoP', ''),
            default => $request,
        };

        self::assertSame(TokenRefusal::InvalidDpopProof, $this->refused($request)->reason);
    }

    public function testAProofIsAcceptedOnce(): void
    {
        $token = $this->bound();
        $proof = $this->tokens->proof($token, $this->now);
        $verifier = $this->verifier();

        $verifier->verify($this->dpop($token, $proof));
        $replayed = $this->refused($this->dpop($token, $proof), $verifier);

        self::assertSame(TokenRefusal::InvalidDpopProof, $replayed->reason);
        // Another process sharing the cache refuses it too.
        self::assertSame(TokenRefusal::InvalidDpopProof, $this->refused($this->dpop($token, $proof))->reason);
    }

    /** @return iterable<string, array{int}> */
    public static function issuedAt(): iterable
    {
        yield 'nearly as late as it may be' => [-59];
        yield 'now' => [0];
        yield 'as far ahead as it may be' => [5];
    }

    #[DataProvider('issuedAt')]
    public function testAProofIsRememberedForAsLongAsItCouldBeAccepted(int $offset): void
    {
        // The proof is accepted while it is at most 60 s old: replayed at each of those seconds, it is refused.
        $token = $this->bound();
        $proof = $this->tokens->proof($token, $this->now, claims: ['iat' => $this->now + $offset]);
        $verifier = $this->verifier();
        $verifier->verify($this->dpop($token, $proof));

        for ($elapsed = 1; $elapsed <= 60 + $offset; ++$elapsed) {
            $this->clock->advance(1);
            $refused = $this->refused($this->dpop($token, $proof), $verifier);
            self::assertSame(TokenRefusal::InvalidDpopProof, $refused->reason, 'Replayed ' . $elapsed . ' s later.');
        }
    }

    public function testAProofRefusedForAnotherReasonSpendsNothing(): void
    {
        $token = $this->bound();
        $proof = $this->tokens->proof($token, $this->now);

        $this->refused($this->dpop($token, $proof, RequestMethodInterface::METHOD_POST));

        self::assertSame('user_1', $this->verifier()->verify($this->dpop($token, $proof))->sub);
    }

    public function testABoundTokenAsBearerIsAnInvalidTokenChallengedInDpop(): void
    {
        $token = $this->bound();
        $request = $this->factory->createServerRequest(RequestMethodInterface::METHOD_GET, self::URL)
            ->withHeader('Authorization', 'Bearer ' . $token)
            ->withHeader('DPoP', $this->tokens->proof($token, $this->now));

        $refused = $this->refused($request);

        self::assertSame(TokenRefusal::InvalidToken, $refused->reason);
        self::assertSame(ChallengeScheme::DPoP, $refused->scheme);
        self::assertSame(
            'DPoP error="invalid_token", algs="ES256 Ed25519 EdDSA RS256", resource_metadata="' . self::METADATA . '"',
            $refused->challenge(),
        );
    }

    public function testAnUnboundTokenAsDpopIsAnInvalidToken(): void
    {
        $token = $this->tokens->sign(Tokens::claims($this->now));

        $refused = $this->refused($this->dpop($token, $this->tokens->proof($token, $this->now)));

        self::assertSame(TokenRefusal::InvalidToken, $refused->reason);
        self::assertSame(ChallengeScheme::DPoP, $refused->scheme);
    }

    public function testAnUnboundBearerTokenWithAStrayProofIsABearerToken(): void
    {
        $token = $this->tokens->sign(Tokens::claims($this->now));
        $request = $this->factory->createServerRequest(RequestMethodInterface::METHOD_GET, self::URL)
            ->withHeader('Authorization', 'Bearer ' . $token)
            ->withHeader('DPoP', $this->tokens->proof($token, $this->now));

        self::assertNull($this->verifier()->verify($request)->jkt);
    }

    public function testRefusalsAfterTheProofAreChallengedInDpop(): void
    {
        $token = $this->bound();

        $request = $this->dpop($token, $this->tokens->proof($token, $this->now));

        $refused = $this->refused($request, requirements: Requirements::scopes('admin'));

        self::assertSame(
            'DPoP error="insufficient_scope", scope="admin", algs="ES256 Ed25519 EdDSA RS256", '
            . 'resource_metadata="' . self::METADATA . '"',
            $refused->challenge(),
        );
    }

    public function testADpopHeaderWithoutAReadableTokenIsABadRequest(): void
    {
        $request = $this->factory->createServerRequest(RequestMethodInterface::METHOD_GET, self::URL)
            ->withHeader('Authorization', 'DPoP');

        $refused = $this->refused($request);

        self::assertSame(TokenRefusal::InvalidRequest, $refused->reason);
        self::assertSame(ChallengeScheme::DPoP, $refused->scheme);
    }

    public function testAReplayCacheThatCannotAnswerRefusesTheRequest(): void
    {
        $token = $this->bound();
        $failing = new class implements ReplayCache {
            #[Override]
            public function claim(string $key, int $ttl): bool
            {
                throw new RuntimeException('Redis is down.');
            }
        };
        $verifier = new Verifier($this->discovery(), Tokens::AUDIENCE, 'https://reports.example.com', $failing);

        $refused = $this->refused($this->dpop($token, $this->tokens->proof($token, $this->now)), $verifier);

        self::assertSame(TokenRefusal::Unavailable, $refused->reason);
        self::assertSame(StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE, $refused->status());
        self::assertInstanceOf(RuntimeException::class, $refused->getPrevious());
    }

    private function key(string $name): JWK
    {
        return match ($name) {
            'rsaClient' => $this->tokens->rsaClient,
            'weakClient' => $this->tokens->weakClient,
            'secretClient' => $this->tokens->secretClient,
            'p384Client' => $this->tokens->p384Client,
            'edClient' => $this->tokens->edClient,
            'x25519Client' => $this->tokens->x25519Client,
            'ed448Client' => $this->tokens->ed448Client,
            default => $this->tokens->client,
        };
    }

    /**
     * The key's public part, saying it is for \$alg alone (RFC 7517 §4.4).
     *
     * @return array<array-key, mixed>
     */
    private static function forAlg(JWK $key, string $alg): array
    {
        return ['alg' => $alg] + $key->toPublic()->all();
    }

    private function bound(?JWK $key = null): string
    {
        return $this->tokens->sign(Tokens::claims($this->now, [
            'cnf' => ['jkt' => Tokens::jkt($key ?? $this->tokens->client)],
        ]));
    }

    private function discovery(): Discovery
    {
        return new Discovery(
            Issuer::fromUrl(Tokens::ISSUER),
            $this->http,
            $this->factory,
            $this->factory,
            clock: $this->clock,
        );
    }

    private function verifier(?Introspection $introspection = null): Verifier
    {
        return new Verifier(
            $this->discovery(),
            Tokens::AUDIENCE,
            'https://reports.example.com',
            $this->replays,
            $introspection,
        );
    }

    private function dpop(
        string $token,
        ?string $proof,
        string $method = RequestMethodInterface::METHOD_GET,
        string $uri = self::URL,
    ): ServerRequestInterface {
        $request = $this->factory->createServerRequest($method, $uri)->withHeader('Authorization', 'DPoP ' . $token);

        return $proof === null ? $request : $request->withHeader('DPoP', $proof);
    }

    private function refused(
        ServerRequestInterface $request,
        ?Verifier $verifier = null,
        ?Requirements $requirements = null,
    ): TokenRefused {
        try {
            ($verifier ?? $this->verifier())->verify($request, $requirements);
        } catch (TokenRefused $refused) {
            return $refused;
        }
        self::fail('The request was accepted.');
    }
}
