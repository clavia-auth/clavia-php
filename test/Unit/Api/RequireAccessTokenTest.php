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
use Clavia\Sdk\Api\ProtectedResourceMetadata;
use Clavia\Sdk\Api\RequireAccessToken;
use Clavia\Sdk\Api\Requirements;
use Clavia\Sdk\Api\Verifier;
use Clavia\Sdk\Discovery;
use Clavia\Sdk\InMemoryReplayCache;
use Clavia\Sdk\Issuer;
use Clavia\Sdk\Test\Unit\Fake\FakeClock;
use Clavia\Sdk\Test\Unit\Fake\FakeHttpClient;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use InvalidArgumentException;
use Nyholm\Psr7\Factory\Psr17Factory;
use Override;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

use function json_decode;

use const JSON_THROW_ON_ERROR;

final class RequireAccessTokenTest extends TestCase
{
    private const string JWKS = 'https://auth.example.com/.well-known/jwks.json';

    private Psr17Factory $factory;
    private FakeClock $clock;
    private Verifier $verifier;

    /** @var list<ServerRequestInterface> what the handler was given */
    private array $handled = [];

    #[Override]
    protected function setUp(): void
    {
        $http = new FakeHttpClient();
        $http->answer(
            'https://auth.example.com/.well-known/openid-configuration',
            $http->json(['issuer' => Tokens::ISSUER, 'jwks_uri' => self::JWKS]),
        );
        $http->answer(self::JWKS, $http->json(Tokens::keys()->jwks()));
        $this->factory = new Psr17Factory();
        $this->clock = new FakeClock();
        $discovery = new Discovery(
            Issuer::fromUrl(Tokens::ISSUER),
            $http,
            $this->factory,
            $this->factory,
            clock: $this->clock,
        );
        $this->verifier = new Verifier(
            $discovery,
            Tokens::AUDIENCE,
            'https://reports.example.com',
            InMemoryReplayCache::forDevelopment($this->clock),
        );
    }

    public function testAGoodTokenReachesTheHandlerAsAnAttribute(): void
    {
        $jwt = Tokens::keys()->sign(Tokens::claims($this->clock->now()->getTimestamp()));

        $middleware = $this->middleware(Requirements::scopes('read:reports'));

        $response = $middleware->process($this->request($jwt), $this->handler());

        self::assertSame(StatusCodeInterface::STATUS_NO_CONTENT, $response->getStatusCode());
        self::assertCount(1, $this->handled);
        $token = $this->handled[0]->getAttribute(AccessToken::class);
        self::assertInstanceOf(AccessToken::class, $token);
        self::assertSame('user_1', $token->sub);
    }

    public function testARefusalIsAnsweredAndTheHandlerNeverCalled(): void
    {
        $jwt = Tokens::keys()->sign(Tokens::claims($this->clock->now()->getTimestamp()));

        $response = $this->middleware(Requirements::scopes('admin'))->process($this->request($jwt), $this->handler());

        self::assertSame(StatusCodeInterface::STATUS_FORBIDDEN, $response->getStatusCode());
        self::assertSame(
            'Bearer error="insufficient_scope", scope="admin", '
            . 'resource_metadata="https://reports.example.com/.well-known/oauth-protected-resource"',
            $response->getHeaderLine('WWW-Authenticate'),
        );
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame('application/json', $response->getHeaderLine('Content-Type'));
        self::assertSame('{"error":"insufficient_scope"}', (string) $response->getBody());
        self::assertSame([], $this->handled);
    }

    public function testNoTokenIsABareChallenge(): void
    {
        $request = $this->factory->createServerRequest(RequestMethodInterface::METHOD_GET, '/');

        $response = $this->middleware(null)->process($request, $this->handler());

        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $response->getStatusCode());
        self::assertSame(
            'Bearer resource_metadata="https://reports.example.com/.well-known/oauth-protected-resource", '
            . 'DPoP algs="ES256 Ed25519 EdDSA RS256", '
            . 'resource_metadata="https://reports.example.com/.well-known/oauth-protected-resource"',
            $response->getHeaderLine('WWW-Authenticate'),
        );
        self::assertSame([], $this->handled);
    }

    public function testTheMetadataNamesTheResourceItsIssuerAndTheHeader(): void
    {
        $handler = new ProtectedResourceMetadata(
            $this->verifier,
            ['read:reports', 'export:reports'],
            $this->factory,
            $this->factory,
        );

        $response = $handler->handle($this->factory->createServerRequest(RequestMethodInterface::METHOD_GET, '/'));

        self::assertSame(StatusCodeInterface::STATUS_OK, $response->getStatusCode());
        self::assertSame('application/json', $response->getHeaderLine('Content-Type'));
        self::assertSame([
            'resource' => 'https://reports.example.com',
            'authorization_servers' => ['https://auth.example.com'],
            'scopes_supported' => ['read:reports', 'export:reports'],
            'bearer_methods_supported' => ['header'],
            'dpop_signing_alg_values_supported' => ['ES256', 'Ed25519', 'EdDSA', 'RS256'],
        ], json_decode((string) $response->getBody(), true, 8, JSON_THROW_ON_ERROR));
    }

    public function testTheMetadataLeavesOutScopesItIsNotGiven(): void
    {
        $handler = new ProtectedResourceMetadata($this->verifier, [], $this->factory, $this->factory);

        $response = $handler->handle($this->factory->createServerRequest(RequestMethodInterface::METHOD_GET, '/'));

        self::assertSame([
            'resource' => 'https://reports.example.com',
            'authorization_servers' => ['https://auth.example.com'],
            'bearer_methods_supported' => ['header'],
            'dpop_signing_alg_values_supported' => ['ES256', 'Ed25519', 'EdDSA', 'RS256'],
        ], json_decode((string) $response->getBody(), true, 8, JSON_THROW_ON_ERROR));
    }

    public function testTheMetadataAnswersHeadAndRefusesOtherMethods(): void
    {
        $handler = new ProtectedResourceMetadata($this->verifier, [], $this->factory, $this->factory);

        $head = $handler->handle($this->factory->createServerRequest(RequestMethodInterface::METHOD_HEAD, '/'));
        $post = $handler->handle($this->factory->createServerRequest(RequestMethodInterface::METHOD_POST, '/'));

        self::assertSame(StatusCodeInterface::STATUS_OK, $head->getStatusCode());
        self::assertSame('', (string) $head->getBody());
        self::assertSame(StatusCodeInterface::STATUS_METHOD_NOT_ALLOWED, $post->getStatusCode());
        self::assertSame('GET, HEAD', $post->getHeaderLine('Allow'));
    }

    public function testTheMetadataRefusesAScopeThatIsNotAToken(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new ProtectedResourceMetadata($this->verifier, ['read reports'], $this->factory, $this->factory);
    }

    private function middleware(?Requirements $requirements): RequireAccessToken
    {
        return new RequireAccessToken($this->verifier, $requirements, $this->factory, $this->factory);
    }

    private function request(string $token): ServerRequestInterface
    {
        return $this->factory->createServerRequest(RequestMethodInterface::METHOD_GET, '/reports')
            ->withHeader('Authorization', 'Bearer ' . $token);
    }

    private function handler(): RequestHandlerInterface
    {
        return new class ($this->handled, $this->factory) implements RequestHandlerInterface {
            /** @param list<ServerRequestInterface> $handled */
            public function __construct(private array &$handled, private readonly Psr17Factory $factory)
            {
            }

            #[Override]
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                $this->handled[] = $request;

                return $this->factory->createResponse(StatusCodeInterface::STATUS_NO_CONTENT);
            }
        };
    }
}
