<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit;

use Clavia\Sdk\ClaviaError;
use Clavia\Sdk\Discovery;
use Clavia\Sdk\Environment;
use Clavia\Sdk\ErrorKind;
use Clavia\Sdk\Issuer;
use Clavia\Sdk\IssuerProblem;
use Clavia\Sdk\IssuerUnavailable;
use Clavia\Sdk\Test\Unit\Fake\ArrayCache;
use Clavia\Sdk\Test\Unit\Fake\FakeClock;
use Clavia\Sdk\Test\Unit\Fake\FakeHttpClient;
use Clavia\Sdk\Test\Unit\Fake\RecordingLogger;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Nyholm\Psr7\Factory\Psr17Factory;
use Override;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\SimpleCache\CacheInterface;

use function array_values;
use function json_encode;
use function serialize;
use function str_contains;

use const JSON_THROW_ON_ERROR;
use const PHP_INT_MAX;

final class DiscoveryTest extends TestCase
{
    private const string ISSUER = 'https://auth.example.com';
    private const string WELL_KNOWN = 'https://auth.example.com/.well-known/openid-configuration';

    private FakeHttpClient $http;
    private FakeClock $clock;
    private RecordingLogger $logger;

    #[Override]
    protected function setUp(): void
    {
        $this->http = new FakeHttpClient();
        $this->clock = new FakeClock();
        $this->logger = new RecordingLogger();
    }

    public function testItReadsTheDocumentWithAGet(): void
    {
        $this->http->answer(self::WELL_KNOWN, $this->http->json(self::metadata()));

        $document = $this->discovery()->document();

        self::assertSame(self::ISSUER, $document->issuer);
        self::assertSame('https://auth.example.com/.well-known/jwks.json', $document->jwksUri);
        self::assertSame('https://auth.example.com/oauth2/token', $document->endpoint('token_endpoint'));
        self::assertNull($document->endpoint('introspection_endpoint'));
        self::assertNull($document->endpoint('scopes_supported'));
        self::assertSame(['openid', 'profile'], $document->metadata['scopes_supported']);
        self::assertCount(1, $this->http->requests);
        self::assertSame(RequestMethodInterface::METHOD_GET, $this->http->requests[0]->getMethod());
        self::assertSame('application/json', $this->http->requests[0]->getHeaderLine('Accept'));
    }

    public function testItIsKeptForItsMaxAge(): void
    {
        $this->http->answer(self::WELL_KNOWN, $this->http->json(self::metadata(), ['Cache-Control' => 'max-age=600']));
        $discovery = $this->discovery();

        $discovery->document();
        $this->clock->advance(599);
        $discovery->document();
        self::assertSame(1, $this->http->sent(self::WELL_KNOWN));

        $this->clock->advance(1);
        $discovery->document();
        self::assertSame(2, $this->http->sent(self::WELL_KNOWN));
    }

    public function testMaxAgeIsCappedAtADay(): void
    {
        $this->http->answer(
            self::WELL_KNOWN,
            $this->http->json(self::metadata(), ['Cache-Control' => 'public, max-age=31536000']),
        );
        $cache = new ArrayCache();
        $discovery = $this->discovery($cache);

        $discovery->document();
        self::assertSame([Discovery::MOST_SECONDS], array_values($cache->ttls));
        $this->clock->advance(Discovery::MOST_SECONDS - 1);
        $discovery->document();
        self::assertSame(1, $this->http->sent(self::WELL_KNOWN));

        $this->clock->advance(1);
        $discovery->document();
        self::assertSame(2, $this->http->sent(self::WELL_KNOWN));
    }

    public function testWithoutMaxAgeItIsKeptAnHour(): void
    {
        $this->http->answer(self::WELL_KNOWN, $this->http->json(self::metadata()));
        $discovery = $this->discovery();

        $discovery->document();
        $this->clock->advance(Discovery::DEFAULT_SECONDS - 1);
        $discovery->document();
        $this->clock->advance(1);
        $discovery->document();

        self::assertSame(2, $this->http->sent(self::WELL_KNOWN));
    }

    /** @return iterable<string, array{string}> */
    public static function uncached(): iterable
    {
        yield 'no-store' => ['no-store'];
        yield 'no-cache' => ['max-age=600, no-cache'];
        yield 'max-age=0' => ['max-age=0'];
    }

    #[DataProvider('uncached')]
    public function testWhatTheIssuerSaysNotToKeepIsNotKept(string $cacheControl): void
    {
        $this->http->answer(
            self::WELL_KNOWN,
            $this->http->json(self::metadata(), ['Cache-Control' => $cacheControl]),
        );
        $discovery = $this->discovery();

        $discovery->document();
        $discovery->document();

        self::assertSame(2, $this->http->sent(self::WELL_KNOWN));
    }

    public function testTheGivenCacheIsSharedByEveryInstance(): void
    {
        $this->http->answer(self::WELL_KNOWN, $this->http->json(self::metadata(), ['Cache-Control' => 'max-age=600']));
        $cache = new ArrayCache();

        $this->discovery($cache)->document();
        $document = $this->discovery($cache)->document();

        self::assertSame(self::ISSUER, $document->issuer);
        self::assertSame(1, $this->http->sent(self::WELL_KNOWN));
        self::assertSame([600], array_values($cache->ttls));
        // The cache holds whatever the clock says: an entry past its time is not used, whatever the cache's TTL.
        $this->clock->advance(600);
        $this->discovery($cache)->document();
        self::assertSame(2, $this->http->sent(self::WELL_KNOWN));
    }

    public function testACacheEntryThatNoLongerReadsIsAMiss(): void
    {
        $this->http->answer(self::WELL_KNOWN, $this->http->json(self::metadata(), ['Cache-Control' => 'max-age=600']));
        $cache = new ArrayCache();
        $this->discovery($cache)->document();
        foreach ($cache->values as $key => $_) {
            $cache->values[$key] = ['until' => PHP_INT_MAX, 'metadata' => ['issuer' => 'https://evil.example']];
        }

        $this->discovery($cache)->document();

        self::assertSame(2, $this->http->sent(self::WELL_KNOWN));
    }

    /** @return iterable<string, array{string}> */
    public static function otherIssuers(): iterable
    {
        yield 'a trailing slash' => ['https://auth.example.com/'];
        yield 'another case' => ['https://Auth.example.com'];
        yield 'another host' => ['https://evil.example.com'];
        yield 'plain http' => ['http://auth.example.com'];
    }

    #[DataProvider('otherIssuers')]
    public function testADocumentNamingAnotherIssuerIsRefused(string $issuer): void
    {
        $this->http->answer(self::WELL_KNOWN, $this->http->json(['issuer' => $issuer] + self::metadata()));

        $error = $this->failure();

        self::assertSame(IssuerProblem::IssuerMismatch, $error->problem);
        self::assertSame(IssuerUnavailable::DISCOVERY, $error->endpoint);
        self::assertStringNotContainsString($issuer, $error->getMessage());
    }

    /** @return iterable<string, array{int}> */
    public static function redirects(): iterable
    {
        yield '301' => [StatusCodeInterface::STATUS_MOVED_PERMANENTLY];
        yield '302' => [StatusCodeInterface::STATUS_FOUND];
        yield '307' => [StatusCodeInterface::STATUS_TEMPORARY_REDIRECT];
        yield '308' => [StatusCodeInterface::STATUS_PERMANENT_REDIRECT];
    }

    #[DataProvider('redirects')]
    public function testARedirectIsAFailureAndIsNotFollowed(int $status): void
    {
        $this->http->answer(
            self::WELL_KNOWN,
            $this->http->raw('', ['Location' => 'https://evil.example.com/.well-known/openid-configuration'], $status),
        );

        $error = $this->failure();

        self::assertSame(IssuerProblem::Redirected, $error->problem);
        self::assertSame($status, $error->status);
        self::assertCount(1, $this->http->requests);
    }

    public function testAnUnexpectedStatusIsLoggedByEndpointAndStatusNeverByBody(): void
    {
        $this->http->answer(
            self::WELL_KNOWN,
            $this->http->json(
                ['error' => 'server_error', 'error_description' => 'secret-internal-detail'],
                status: StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE,
            ),
        );

        $error = $this->failure();

        self::assertSame(IssuerProblem::UnexpectedStatus, $error->problem);
        self::assertSame(StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE, $error->status);
        self::assertCount(1, $this->logger->lines);
        self::assertSame('warning', $this->logger->lines[0]['level']);
        self::assertSame([
            'endpoint' => 'openid-configuration',
            'problem' => 'unexpected_status',
            'status' => StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE,
        ], $this->logger->lines[0]['context']);
        $this->assertNothingLeaks('secret-internal-detail', $error);
    }

    /** @return iterable<string, array{ResponseInterface, IssuerProblem}> */
    public static function malformed(): iterable
    {
        $http = new FakeHttpClient();
        $metadata = self::metadata();

        yield 'not JSON' => [$http->raw('<html>secret-internal-detail</html>'), IssuerProblem::NotJson];
        yield 'truncated JSON' => [$http->raw('{"issuer": "secret-internal-detail'), IssuerProblem::NotJson];
        yield 'a JSON array' => [$http->json(['secret-internal-detail']), IssuerProblem::NotJson];
        yield 'an empty JSON array' => [$http->raw('[]'), IssuerProblem::NotJson];
        yield 'a JSON string' => [$http->raw('"secret-internal-detail"'), IssuerProblem::NotJson];
        yield 'an HTML media type' => [
            $http->raw(json_encode($metadata, JSON_THROW_ON_ERROR), ['Content-Type' => 'text/html']),
            IssuerProblem::NotJson,
        ];
        yield 'no issuer' => [$http->json(['issuer' => null] + $metadata), IssuerProblem::Malformed];
        yield 'no jwks_uri' => [$http->json(['jwks_uri' => null] + $metadata), IssuerProblem::Malformed];
        yield 'an http jwks_uri' => [
            $http->json(['jwks_uri' => 'http://auth.example.com/jwks'] + $metadata),
            IssuerProblem::Malformed,
        ];
        yield 'an http endpoint' => [
            $http->json(['token_endpoint' => 'http://auth.example.com/token'] + $metadata),
            IssuerProblem::Malformed,
        ];
        yield 'an endpoint that is not a string' => [
            $http->json(['userinfo_endpoint' => ['https://auth.example.com/userinfo']] + $metadata),
            IssuerProblem::Malformed,
        ];
    }

    #[DataProvider('malformed')]
    public function testAMalformedDocumentIsAFailure(ResponseInterface $response, IssuerProblem $problem): void
    {
        $this->http->answer(self::WELL_KNOWN, $response);

        $error = $this->failure();

        self::assertSame($problem, $error->problem);
        self::assertCount(1, $this->logger->lines);
        $this->assertNothingLeaks('secret-internal-detail', $error);
    }

    public function testAJsonMediaTypeWithParametersIsJson(): void
    {
        $this->http->answer(
            self::WELL_KNOWN,
            $this->http->json(self::metadata(), ['Content-Type' => 'application/json; charset=utf-8']),
        );

        self::assertSame(self::ISSUER, $this->discovery()->document()->issuer);
    }

    public function testAnUnreachableIssuerIsAFailure(): void
    {
        $this->http->answer(self::WELL_KNOWN, $this->http->failure());

        $error = $this->failure();

        self::assertSame(IssuerProblem::Unreachable, $error->problem);
        self::assertNull($error->status);
        self::assertNotNull($error->getPrevious());
    }

    public function testADevelopmentIssuerOnThisMachineIsCalledOverHttp(): void
    {
        $issuer = Issuer::fromUrl('http://localhost:8080', Environment::Development);
        $this->http->answer(
            'http://localhost:8080/.well-known/openid-configuration',
            $this->http->json(['issuer' => 'http://localhost:8080', 'jwks_uri' => 'http://localhost:8080/jwks']),
        );

        $factory = new Psr17Factory();
        $discovery = new Discovery($issuer, $this->http, $factory, $factory, clock: $this->clock);

        self::assertSame('http://localhost:8080/jwks', $discovery->document()->jwksUri);
    }

    public function testTheErrorIsOneOfTheClosedSet(): void
    {
        $this->http->answer(self::WELL_KNOWN, $this->http->failure());

        $error = $this->failure();

        self::assertInstanceOf(ClaviaError::class, $error);
        self::assertSame(ErrorKind::IssuerUnavailable, $error->kind());
        self::assertSame('IssuerUnavailable', $error->kind()->value);
        self::assertSame('The issuer\'s openid-configuration could not be used: unreachable.', $error->getMessage());
    }

    /** @return array<string, mixed> */
    private static function metadata(): array
    {
        return [
            'issuer' => self::ISSUER,
            'jwks_uri' => 'https://auth.example.com/.well-known/jwks.json',
            'authorization_endpoint' => 'https://auth.example.com/oauth2/authorize',
            'token_endpoint' => 'https://auth.example.com/oauth2/token',
            'scopes_supported' => ['openid', 'profile'],
            'op_policy_uri' => 'http://example.com/policy',
        ];
    }

    private function discovery(?CacheInterface $cache = null): Discovery
    {
        return new Discovery(
            Issuer::fromUrl(self::ISSUER),
            $this->http,
            new Psr17Factory(),
            new Psr17Factory(),
            $cache,
            $this->clock,
            $this->logger,
        );
    }

    private function failure(): IssuerUnavailable
    {
        try {
            $this->discovery()->document();
        } catch (IssuerUnavailable $error) {
            return $error;
        }
        self::fail('The document was read.');
    }

    private function assertNothingLeaks(string $secret, IssuerUnavailable $error): void
    {
        self::assertFalse(str_contains($error->getMessage(), $secret), 'The body reached the message.');
        self::assertFalse(str_contains(serialize($this->logger->lines), $secret), 'The body reached the log.');
    }
}
