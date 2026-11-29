<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit\Management;

use Clavia\Sdk\ClaviaError;
use Clavia\Sdk\ClientAuthentication;
use Clavia\Sdk\Discovery;
use Clavia\Sdk\Environment;
use Clavia\Sdk\ErrorKind;
use Clavia\Sdk\Issuer;
use Clavia\Sdk\IssuerProblem;
use Clavia\Sdk\IssuerUnavailable;
use Clavia\Sdk\Management\ClientCredentials;
use Clavia\Sdk\Management\ManagementClient;
use Clavia\Sdk\Management\ManagementError;
use Clavia\Sdk\Test\Unit\Fake\ArrayCache;
use Clavia\Sdk\Test\Unit\Fake\FakeClock;
use Clavia\Sdk\Test\Unit\Fake\FakeHttpClient;
use Clavia\Sdk\Test\Unit\Fake\RecordingLogger;
use Closure;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use InvalidArgumentException;
use Nyholm\Psr7\Factory\Psr17Factory;
use Override;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\SimpleCache\CacheInterface;
use Throwable;

use function array_map;
use function base64_decode;
use function explode;
use function fopen;
use function json_decode;
use function json_encode;
use function parse_str;
use function print_r;
use function serialize;
use function str_starts_with;
use function substr;
use function urldecode;

use const JSON_THROW_ON_ERROR;

/**
 * The generated client against a scripted issuer and Management API: what it sends, with which token, and what it
 * makes of each answer (clavia's `docs/design/sdks.md` §5.7), as clavia-js-core's `test/management/client.test.ts`.
 */
final class ManagementClientTest extends TestCase
{
    private const string ISSUER = 'https://auth.example.com';
    private const string WELL_KNOWN = self::ISSUER . '/.well-known/openid-configuration';
    private const string TOKEN = self::ISSUER . '/oauth2/token';
    private const string BASE = 'https://management.example.com/api/v1';
    private const string AUDIENCE = 'https://management.example.com/api/v1/';
    private const string CLIENT_ID = 'machine';
    private const string SECRET = 'the+secret/of=machine';
    private const array USER = [
        'id' => 'usr_1',
        'connection' => 'password',
        'email' => 'ada@example.com',
        'email_verified' => true,
        'is_active' => true,
        'has_password' => true,
        'mfa_enrolled' => false,
        'passkey_count' => 0,
        'name' => 'Ada',
        'given_name' => null,
        'family_name' => null,
        'nickname' => null,
        'picture' => null,
        'locale' => null,
        'created_at' => '2026-11-28T12:00:00Z',
        'updated_at' => '2026-11-28T12:00:00Z',
        'app_metadata' => [],
    ];

    private FakeHttpClient $http;
    private FakeClock $clock;
    private RecordingLogger $logger;

    #[Override]
    protected function setUp(): void
    {
        $this->http = new FakeHttpClient();
        $this->clock = new FakeClock();
        $this->logger = new RecordingLogger();
        $this->http->answer(self::WELL_KNOWN, $this->http->json([
            'issuer' => self::ISSUER,
            'jwks_uri' => self::ISSUER . '/.well-known/jwks.json',
            'token_endpoint' => self::TOKEN,
        ]));
        $this->tokens(300);
    }

    // --- Calls ------------------------------------------------------------------------------------------------------

    public function testItCreatesAUserWithItsOwnTokenAndReturnsWhatTheApiAnswered(): void
    {
        $this->http->answer(
            self::BASE . '/users',
            $this->http->json(self::USER, [], StatusCodeInterface::STATUS_CREATED),
        );

        $user = $this->client()->users()->create(['email' => 'ada@example.com', 'name' => 'Ada']);

        self::assertSame(self::USER, $user);
        $call = $this->sentTo(self::BASE . '/users')[0];
        self::assertSame(RequestMethodInterface::METHOD_POST, $call->getMethod());
        self::assertSame('Bearer token-1', $call->getHeaderLine('Authorization'));
        self::assertSame('application/json', $call->getHeaderLine('Content-Type'));
        self::assertSame('application/json', $call->getHeaderLine('Accept'));
        self::assertSame('{"email":"ada@example.com","name":"Ada"}', (string) $call->getBody());
    }

    public function testItAsksForTheTokenByClientCredentialsForTheAudienceAsRegistered(): void
    {
        $this->http->answer(self::BASE . '/users', $this->page());

        $this->client()->users()->list();

        $token = $this->sentTo(self::TOKEN)[0];
        $form = self::form($token);
        self::assertSame(RequestMethodInterface::METHOD_POST, $token->getMethod());
        self::assertSame('client_credentials', $form['grant_type']);
        self::assertSame(self::AUDIENCE, $form['audience']);
        self::assertArrayNotHasKey('scope', $form);
        self::assertArrayNotHasKey('client_secret', $form);
        // Each half form-urlencoded before it is joined (RFC 6749 §2.3.1).
        $basic = (string) base64_decode(substr($token->getHeaderLine('Authorization'), 6), true);
        self::assertStringStartsWith('Basic ', $token->getHeaderLine('Authorization'));
        self::assertSame([self::CLIENT_ID, self::SECRET], array_map(urldecode(...), explode(':', $basic)));
    }

    public function testItNamesTheScopesAndPostsTheSecretWhenTheClientIsRegisteredSo(): void
    {
        $this->http->answer(self::BASE . '/users', $this->page());

        $this->client(scopes: ['read:users', 'create:users'], authentication: ClientAuthentication::ClientSecretPost)
            ->users()->list();

        $token = $this->sentTo(self::TOKEN)[0];
        $form = self::form($token);
        self::assertSame('read:users create:users', $form['scope']);
        self::assertSame(self::CLIENT_ID, $form['client_id']);
        self::assertSame(self::SECRET, $form['client_secret']);
        self::assertFalse($token->hasHeader('Authorization'));
    }

    public function testPathParametersAreEncodedAndTheQueryIsTheQuery(): void
    {
        $this->http->answer(self::BASE . '/users/usr%2F1', $this->http->json(self::USER));
        $this->http->answer(self::BASE . '/users?page=2&per_page=5&q=ada%20lovelace', $this->page());
        $this->http->answer(self::BASE . '/users/usr_1/sessions', $this->http->json(['items' => []]));
        $client = $this->client();

        $client->users()->get('usr/1');
        $client->users()->list(['page' => 2, 'per_page' => 5, 'q' => 'ada lovelace']);

        self::assertSame(1, $this->http->sent(self::BASE . '/users/usr%2F1'));
        self::assertSame(1, $this->http->sent(self::BASE . '/users?page=2&per_page=5&q=ada%20lovelace'));
    }

    /** @return iterable<string, array{Closure(ManagementClient): mixed}> */
    public static function oneResourceRefused(): iterable
    {
        yield '..' => [static fn (ManagementClient $client): mixed => $client->users()->endSession('usr_1', '..')];
        yield '.' => [static fn (ManagementClient $client): mixed => $client->roles()->unassign('rol_1', '.')];
        yield 'empty' => [static fn (ManagementClient $client): mixed => $client->users()->get('')];
    }

    /** @param Closure(ManagementClient): mixed $call */
    #[DataProvider('oneResourceRefused')]
    public function testAPathParameterThatNamesNoOneResourceIsRefusedAndNothingSent(Closure $call): void
    {
        try {
            $call($this->client());
            self::fail('The call was made.');
        } catch (InvalidArgumentException) {
        }

        self::assertSame([], $this->http->requests);
    }

    public function testAnEncodedDotSegmentIsSentAsTheLiteralItIs(): void
    {
        $this->http->answer(self::BASE . '/users/%252e%252e', $this->http->json(self::USER));

        $this->client()->users()->get('%2e%2e');

        self::assertSame(1, $this->http->sent(self::BASE . '/users/%252e%252e'));
    }

    public function testItReachesAManagementApiServedUnderAPath(): void
    {
        $this->http->answer('https://management.example.com/clavia/api/v1/users/usr_1', $this->http->json(self::USER));

        $user = $this->client('https://management.example.com/clavia/api/v1/')->users()->get('usr_1');

        self::assertSame(self::USER, $user);
    }

    public function testANoContentAnswerIsNothing(): void
    {
        $this->http->answer(
            self::BASE . '/users/usr_1',
            $this->http->raw('', [], StatusCodeInterface::STATUS_NO_CONTENT),
        );

        $this->client()->users()->delete('usr_1');

        $sent = $this->sentTo(self::BASE . '/users/usr_1');
        self::assertSame(RequestMethodInterface::METHOD_DELETE, $sent[0]->getMethod());
    }

    public function testBytesAreSentInTheirOwnTypeAndReadBack(): void
    {
        $png = "\x89PNG\r\n";
        $this->http->answer(
            self::BASE . '/clients/app/logo',
            $this->http->raw('', [], StatusCodeInterface::STATUS_NO_CONTENT),
            $this->http->raw($png, ['Content-Type' => 'image/png']),
        );
        $this->http->answer(
            self::BASE . '/jobs/users-imports?connection=password',
            $this->http->json(['id' => 'job_1'], [], StatusCodeInterface::STATUS_ACCEPTED),
        );
        $client = $this->client();

        $client->clients()->setLogo('app', $png, 'image/png');
        $logo = $client->clients()->getLogo('app');
        $client->users()->import("{\"email\":\"ada@example.com\"}\n", ['connection' => 'password']);

        $logos = $this->sentTo(self::BASE . '/clients/app/logo');
        $put = $logos[0] ?? self::fail('No logo was sent.');
        $get = $logos[1] ?? self::fail('No logo was asked for.');
        self::assertSame('image/png', $put->getHeaderLine('Content-Type'));
        self::assertSame($png, (string) $put->getBody());
        self::assertSame('image/png, image/jpeg, image/webp', $get->getHeaderLine('Accept'));
        self::assertSame('image/png', $logo->contentType);
        self::assertSame($png, $logo->contents());
        $import = $this->sentTo(self::BASE . '/jobs/users-imports?connection=password')[0];
        self::assertSame('application/x-ndjson', $import->getHeaderLine('Content-Type'));
        self::assertSame("{\"email\":\"ada@example.com\"}\n", (string) $import->getBody());
    }

    public function testAnEmptyBodyIsTheEmptyObject(): void
    {
        $this->http->answer(
            self::BASE . '/roles',
            $this->http->json(['id' => 'rol_1'], [], StatusCodeInterface::STATUS_CREATED),
        );

        try {
            /** @psalm-suppress InvalidArgument the API refuses it: what is sent is what is checked here */
            $this->client()->roles()->create([]);
        } catch (Throwable) {
        }

        self::assertSame('{}', (string) $this->sentTo(self::BASE . '/roles')[0]->getBody());
    }

    public function testItFollowsNoRedirect(): void
    {
        $this->http->answer(
            self::BASE . '/users/usr_1',
            $this->http->raw(
                '',
                ['Location' => 'https://elsewhere.example.com/api/v1/users/usr_1'],
                StatusCodeInterface::STATUS_FOUND,
            ),
        );

        $error = $this->refusal(fn () => $this->client()->users()->get('usr_1'));

        self::assertSame(StatusCodeInterface::STATUS_FOUND, $error->status);
        self::assertSame(1, $this->http->sent(self::BASE . '/users/usr_1'));
        self::assertSame(0, $this->http->sent('https://elsewhere.example.com/api/v1/users/usr_1'));
    }

    /** @return iterable<string, array{string, Environment}> */
    public static function refusedBaseUrls(): iterable
    {
        yield 'plain http' => ['http://management.example.com/api/v1', Environment::Development];
        yield 'plain http to this machine, in production' => ['http://localhost:8081/api/v1', Environment::Production];
        yield 'credentials' => ['https://user:pass@management.example.com/api/v1', Environment::Production];
        yield 'short of /api/v1' => ['https://management.example.com', Environment::Production];
        yield 'another version' => ['https://management.example.com/api/v2', Environment::Production];
        yield 'a query' => ['https://management.example.com/api/v1?x=1', Environment::Production];
        yield 'a fragment' => ['https://management.example.com/api/v1#x', Environment::Production];
        yield 'no URL' => ['management.example.com/api/v1', Environment::Production];
    }

    #[DataProvider('refusedBaseUrls')]
    public function testABaseUrlThatIsNotTheApisHttpsUrlIsRefused(string $baseUrl, Environment $environment): void
    {
        try {
            new ManagementClient($baseUrl, $this->credentials(environment: $environment));
            self::fail('The base URL was taken.');
        } catch (InvalidArgumentException $refused) {
            self::assertStringContainsString('ending with /api/v1', $refused->getMessage());
            self::assertStringNotContainsString('pass', $refused->getMessage());
        }
    }

    public function testPlainHttpToThisMachineIsTakenInDevelopment(): void
    {
        $client = new ManagementClient(
            'http://127.0.0.1:8081/api/v1',
            $this->credentials(environment: Environment::Development),
        );

        self::assertSame('0.6.1', $client::RELEASE);
    }

    public function testItStatesItsReleaseAndScopesAndAnOperationsClassPerTag(): void
    {
        $client = $this->client();

        self::assertMatchesRegularExpression('/^\d+\.\d+\.\d+$/', ManagementClient::RELEASE);
        self::assertArrayHasKey('delete:webhooks', ManagementClient::SCOPES);
        self::assertIsCallable($client->users()->listSessions(...));
        self::assertIsCallable($client->users()->endSession(...));
        self::assertIsCallable($client->users()->import(...));
        self::assertIsCallable($client->clients()->rotateSecret(...));
        self::assertIsCallable($client->roles()->listUsers(...));
        self::assertIsCallable($client->resourceServers()->listAuthorizationModels(...));
        self::assertIsCallable($client->samlKeys()->rotate(...));
        self::assertIsCallable($client->audit()->listEvents(...));
        self::assertIsCallable($client->initialAccessTokens()->issue(...));
        self::assertIsCallable($client->provisioningTokens()->revoke(...));
        self::assertIsCallable($client->webhooks()->test(...));
        self::assertIsCallable($client->connections()->refreshMetadata(...));
        self::assertIsCallable($client->signingKeys()->rotate(...));
        self::assertSame([], $this->http->requests);
    }

    // --- The token --------------------------------------------------------------------------------------------------

    public function testTheTokenIsKeptUntilAMinuteBeforeItExpires(): void
    {
        $this->http->answer(self::BASE . '/users/usr_1', $this->http->json(self::USER));
        $client = $this->client();

        $client->users()->get('usr_1');
        $this->clock->advance(239);
        $client->users()->get('usr_1');
        self::assertSame(1, $this->http->sent(self::TOKEN));

        $this->clock->advance(1);
        $client->users()->get('usr_1');

        self::assertSame(2, $this->http->sent(self::TOKEN));
        self::assertSame(
            ['Bearer token-1', 'Bearer token-1', 'Bearer token-2'],
            array_map(
                static fn (RequestInterface $request): string => $request->getHeaderLine('Authorization'),
                $this->sentTo(self::BASE . '/users/usr_1'),
            ),
        );
    }

    public function testATokenThatExpiresWithinTheMinuteIsNotKept(): void
    {
        $this->tokens(60);
        $this->http->answer(self::BASE . '/users/usr_1', $this->http->json(self::USER));
        $client = $this->client();

        $client->users()->get('usr_1');
        $client->users()->get('usr_1');

        self::assertSame(2, $this->http->sent(self::TOKEN));
    }

    public function testATokenWithNoLifetimeIsNotKept(): void
    {
        $this->http->answer(self::TOKEN, $this->http->json(['access_token' => 'token-1', 'token_type' => 'Bearer']));
        $this->http->answer(self::BASE . '/users/usr_1', $this->http->json(self::USER));
        $client = $this->client();

        $client->users()->get('usr_1');
        $client->users()->get('usr_1');

        self::assertSame(2, $this->http->sent(self::TOKEN));
    }

    public function testTheTokenIsKeptInTheCacheGivenForEveryProcess(): void
    {
        $cache = new ArrayCache();
        $this->http->answer(self::BASE . '/users/usr_1', $this->http->json(self::USER));

        $this->client(cache: $cache)->users()->get('usr_1');
        // Another process: its own objects, the same cache.
        $this->client(cache: $cache)->users()->get('usr_1');

        self::assertSame(1, $this->http->sent(self::TOKEN));
        self::assertContains(240, $cache->ttls);
        $this->clock->advance(240);
        $this->client(cache: $cache)->users()->get('usr_1');
        self::assertSame(2, $this->http->sent(self::TOKEN));
    }

    public function testATokenForOtherScopesIsNotTakenFromTheCache(): void
    {
        $cache = new ArrayCache();
        $this->http->answer(self::BASE . '/users/usr_1', $this->http->json(self::USER));

        $this->client(cache: $cache)->users()->get('usr_1');
        $this->client(cache: $cache, scopes: ['read:users'])->users()->get('usr_1');

        self::assertSame(2, $this->http->sent(self::TOKEN));
    }

    public function testA401TakesANewTokenOnceAndTheCallIsSentAgainWithItsBody(): void
    {
        $this->http->answer(
            self::BASE . '/users',
            $this->bearerError('invalid_token'),
            $this->http->json(self::USER, [], StatusCodeInterface::STATUS_CREATED),
        );

        $user = $this->client()->users()->create(['email' => 'ada@example.com']);

        self::assertSame(self::USER, $user);
        $sent = $this->sentTo(self::BASE . '/users');
        self::assertSame(
            ['Bearer token-1', 'Bearer token-2'],
            array_map(static fn (RequestInterface $r): string => $r->getHeaderLine('Authorization'), $sent),
        );
        self::assertSame(
            ['{"email":"ada@example.com"}', '{"email":"ada@example.com"}'],
            array_map(static fn (RequestInterface $r): string => (string) $r->getBody(), $sent),
        );
    }

    public function testA401WithABareChallengeTakesANewTokenToo(): void
    {
        $this->http->answer(
            self::BASE . '/users/usr_1',
            $this->http->json([], ['WWW-Authenticate' => 'Bearer'], StatusCodeInterface::STATUS_UNAUTHORIZED),
            $this->http->json(self::USER),
        );

        self::assertSame(self::USER, $this->client()->users()->get('usr_1'));
        self::assertSame(2, $this->http->sent(self::TOKEN));
    }

    public function testASecond401IsTheCallers(): void
    {
        $this->http->answer(self::BASE . '/users/usr_1', $this->bearerError('invalid_token'));

        $error = $this->refusal(fn () => $this->client()->users()->get('usr_1'));

        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $error->status);
        self::assertSame('invalid_token', $error->title);
        self::assertSame('invalid_token', $error->errorCode);
        self::assertSame('Bearer error="invalid_token"', $error->challenge);
        self::assertSame(2, $this->http->sent(self::BASE . '/users/usr_1'));
        self::assertSame(2, $this->http->sent(self::TOKEN));
    }

    public function testA401AskingForAStrongerSignInIsNotRetried(): void
    {
        $this->http->answer(self::BASE . '/users/usr_1', $this->bearerError(
            'insufficient_user_authentication',
            ', acr_values="urn:clavia:acr:mfa"',
        ));

        $error = $this->refusal(fn () => $this->client()->users()->get('usr_1'));

        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $error->status);
        self::assertSame('insufficient_user_authentication', $error->errorCode);
        self::assertStringContainsString('acr_values="urn:clavia:acr:mfa"', (string) $error->challenge);
        self::assertSame(1, $this->http->sent(self::BASE . '/users/usr_1'));
        self::assertSame(1, $this->http->sent(self::TOKEN));
    }

    public function testA401ToABodyThatCannotBeSentAgainIsNotRetried(): void
    {
        $this->http->answer(self::BASE . '/jobs/users-imports', $this->bearerError('invalid_token'));
        $stream = (new Psr17Factory())->createStreamFromResource(self::unseekable());

        $error = $this->refusal(fn () => $this->client()->users()->import($stream));

        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $error->status);
        self::assertSame(1, $this->http->sent(self::BASE . '/jobs/users-imports'));
    }

    /** @return iterable<string, array{int}> */
    public static function notRetried(): iterable
    {
        yield '400' => [StatusCodeInterface::STATUS_BAD_REQUEST];
        yield '403' => [StatusCodeInterface::STATUS_FORBIDDEN];
        yield '404' => [StatusCodeInterface::STATUS_NOT_FOUND];
        yield '409' => [StatusCodeInterface::STATUS_CONFLICT];
        yield '429' => [StatusCodeInterface::STATUS_TOO_MANY_REQUESTS];
        yield '500' => [StatusCodeInterface::STATUS_INTERNAL_SERVER_ERROR];
        yield '503' => [StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE];
    }

    #[DataProvider('notRetried')]
    public function testNothingButA401IsRetried(int $status): void
    {
        $this->http->answer(self::BASE . '/users/usr_1', $this->problem($status), $this->http->json(self::USER));

        $error = $this->refusal(fn () => $this->client()->users()->get('usr_1'));

        self::assertSame($status, $error->status);
        self::assertSame(1, $this->http->sent(self::BASE . '/users/usr_1'));
        self::assertSame(1, $this->http->sent(self::TOKEN));
    }

    public function testATokenRefusedByTheIssuerIsAnIssuerUnavailableWithItsCodeAndNoCallIsMade(): void
    {
        $this->http->answer(self::TOKEN, $this->http->json(
            ['error' => 'invalid_client', 'error_description' => 'The secret ' . self::SECRET . ' is wrong.'],
            [],
            StatusCodeInterface::STATUS_UNAUTHORIZED,
        ));

        try {
            $this->client()->users()->get('usr_1');
            self::fail('The call was made.');
        } catch (IssuerUnavailable $error) {
            self::assertSame('token_endpoint', $error->endpoint);
            self::assertSame(IssuerProblem::UnexpectedStatus, $error->problem);
            self::assertSame('invalid_client', $error->errorCode);
            self::assertStringNotContainsString(self::SECRET, $error->getMessage());
        }

        self::assertSame(0, $this->http->sent(self::BASE . '/users/usr_1'));
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function unusableTokens(): iterable
    {
        yield 'no access_token' => [['token_type' => 'Bearer', 'expires_in' => 300]];
        yield 'an empty one' => [['access_token' => '', 'token_type' => 'Bearer', 'expires_in' => 300]];
        yield 'a DPoP-bound one' => [['access_token' => 'token-1', 'token_type' => 'DPoP', 'expires_in' => 300]];
        yield 'no token_type' => [['access_token' => 'token-1', 'expires_in' => 300]];
    }

    /** @param array<string, mixed> $answer */
    #[DataProvider('unusableTokens')]
    public function testATokenAnswerThatCannotBeUsedIsRefused(array $answer): void
    {
        $this->http->answer(self::TOKEN, $this->http->json($answer));

        try {
            $this->client()->users()->get('usr_1');
            self::fail('The call was made.');
        } catch (IssuerUnavailable $error) {
            self::assertSame(IssuerProblem::Malformed, $error->problem);
        }
        self::assertSame(0, $this->http->sent(self::BASE . '/users/usr_1'));
    }

    public function testAnIssuerThatNamesNoTokenEndpointIsRefused(): void
    {
        $this->http->answer(self::WELL_KNOWN, $this->http->json([
            'issuer' => self::ISSUER,
            'jwks_uri' => self::ISSUER . '/.well-known/jwks.json',
        ]));

        $this->expectException(IssuerUnavailable::class);

        $this->client()->users()->get('usr_1');
    }

    /** @return iterable<string, array{string, string, list<string>}> */
    public static function refusedCredentials(): iterable
    {
        yield 'no audience' => ['', 'machine', []];
        yield 'no client id' => [self::AUDIENCE, '', []];
        yield 'a scope that is two' => [self::AUDIENCE, 'machine', ['read:users create:users']];
        yield 'an empty scope' => [self::AUDIENCE, 'machine', ['']];
    }

    /** @param list<string> $scopes */
    #[DataProvider('refusedCredentials')]
    public function testCredentialsThatAreNoneAreRefused(string $audience, string $clientId, array $scopes): void
    {
        $this->expectException(InvalidArgumentException::class);

        new ClientCredentials($this->discovery(), $audience, $clientId, self::SECRET, scopes: $scopes);
    }

    public function testAnEmptySecretIsRefused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new ClientCredentials($this->discovery(), self::AUDIENCE, self::CLIENT_ID, '');
    }

    // --- Refusals ---------------------------------------------------------------------------------------------------

    public function testAProblemDocumentIsAManagementError(): void
    {
        $this->http->answer(self::BASE . '/users', $this->http->raw(json_encode([
            'type' => 'https://example.com/problems/a-rule',
            'title' => 'Unprocessable Content',
            'status' => StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY,
            'detail' => 'The request breaks a rule.',
            'errors' => [
                ['pointer' => '/email', 'detail' => 'Not an address.'],
                ['parameter' => 'connection', 'detail' => 'No such pool.'],
                'not a violation',
                ['pointer' => '/name'],
            ],
        ], JSON_THROW_ON_ERROR), [
            'Content-Type' => 'application/problem+json',
        ], StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY));

        $error = $this->refusal(fn () => $this->client()->users()->create(['email' => 'not-an-address']));

        self::assertInstanceOf(ClaviaError::class, $error);
        self::assertSame(ErrorKind::ManagementError, $error->kind());
        self::assertSame(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, $error->status);
        self::assertSame('https://example.com/problems/a-rule', $error->type);
        self::assertSame('Unprocessable Content', $error->title);
        self::assertSame('The request breaks a rule.', $error->detail);
        self::assertCount(3, $error->errors);
        self::assertSame('/email', $error->errors[0]->pointer);
        self::assertSame('Not an address.', $error->errors[0]->detail);
        self::assertNull($error->errors[0]->parameter);
        self::assertSame('connection', $error->errors[1]->parameter);
        self::assertSame('Invalid.', $error->errors[2]->detail);
        self::assertNull($error->retryAfter);
        self::assertNull($error->challenge);
        self::assertNull($error->errorCode);
        // The message is the status: what the API wrote is the application's to show or not.
        self::assertSame('The Management API answered 422.', $error->getMessage());
    }

    public function testAnErrorThatIsNoProblemDocumentIsItsStatus(): void
    {
        $this->http->answer(
            self::BASE . '/users/usr_1',
            $this->http->raw(
                '<h1>Bad gateway</h1>',
                ['Content-Type' => 'text/html'],
                StatusCodeInterface::STATUS_BAD_GATEWAY,
            ),
        );

        $error = $this->refusal(fn () => $this->client()->users()->get('usr_1'));

        self::assertSame(StatusCodeInterface::STATUS_BAD_GATEWAY, $error->status);
        self::assertSame('Bad Gateway', $error->title);
        self::assertSame('about:blank', $error->type);
        self::assertNull($error->detail);
        self::assertSame([], $error->errors);
    }

    public function testA429CarriesItsRetryAfterAndIsNotRetried(): void
    {
        $this->http->answer(
            self::BASE . '/users/usr_1',
            $this->problem(StatusCodeInterface::STATUS_TOO_MANY_REQUESTS, ['Retry-After' => '30']),
        );

        $error = $this->refusal(fn () => $this->client()->users()->get('usr_1'));

        self::assertSame(30, $error->retryAfter);
        self::assertSame(1, $this->http->sent(self::BASE . '/users/usr_1'));
    }

    public function testARetryAfterThatIsADateIsTheSecondsUntilIt(): void
    {
        // The clock is at 2026-11-29T12:00:00Z.
        $this->http->answer(
            self::BASE . '/users/usr_1',
            $this->problem(StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE, [
                'Retry-After' => 'Sun, 29 Nov 2026 12:02:00 GMT',
            ]),
        );

        self::assertSame(120, $this->refusal(fn () => $this->client()->users()->get('usr_1'))->retryAfter);
    }

    public function testARetryAfterOnAnotherStatusOrUnreadableIsNone(): void
    {
        $this->http->answer(
            self::BASE . '/users/usr_1',
            $this->problem(StatusCodeInterface::STATUS_CONFLICT, ['Retry-After' => '30']),
            $this->problem(StatusCodeInterface::STATUS_TOO_MANY_REQUESTS, ['Retry-After' => 'soon']),
        );
        $client = $this->client();

        self::assertNull($this->refusal(fn () => $client->users()->get('usr_1'))->retryAfter);
        self::assertNull($this->refusal(fn () => $client->users()->get('usr_1'))->retryAfter);
    }

    public function testNoAnswerIsAManagementErrorWithNoStatus(): void
    {
        $error = $this->refusal(fn () => $this->client()->users()->get('usr_1'));

        self::assertNull($error->status);
        self::assertNotNull($error->getPrevious());
    }

    public function testAnAnswerThatIsNoJsonIsAManagementErrorWithNoStatus(): void
    {
        $this->http->answer(self::BASE . '/users/usr_1', $this->http->raw('<html>', ['Content-Type' => 'text/html']));

        self::assertNull($this->refusal(fn () => $this->client()->users()->get('usr_1'))->status);
    }

    public function testFailuresAreLoggedByOperationStatusAndCodeAndNothingSecretLeaves(): void
    {
        $this->http->answer(self::BASE . '/users/usr_1', $this->bearerError('invalid_token'));

        $error = $this->refusal(fn () => $this->client()->users()->get('usr_1'));

        $failures = [];
        foreach ($this->logger->lines as $line) {
            $failures[] = $line['context'];
        }
        self::assertContains(
            [
                'operation' => 'getUser',
                'kind' => 'ManagementError',
                'status' => StatusCodeInterface::STATUS_UNAUTHORIZED,
                'code' => 'invalid_token',
            ],
            $failures,
        );
        $everything = serialize($this->logger->lines) . $error->getMessage() . serialize($error->errors);
        foreach (['token-1', 'token-2', self::SECRET] as $secret) {
            self::assertStringNotContainsString($secret, $everything);
        }
    }

    public function testTheCredentialsShowNeitherTheSecretNorTheToken(): void
    {
        $this->http->answer(self::BASE . '/users/usr_1', $this->http->json(self::USER));
        $credentials = $this->credentials();
        (new ManagementClient(self::BASE, $credentials))->users()->get('usr_1');

        $dumped = print_r($credentials, true);

        self::assertStringNotContainsString(self::SECRET, $dumped);
        self::assertStringNotContainsString('token-1', $dumped);
        self::assertStringContainsString('[hidden]', $dumped);
    }

    // --- Set-up ----------------------------------------------------------------------------------------------------

    /** @param list<string> $scopes */
    private function client(
        string $baseUrl = self::BASE,
        ?CacheInterface $cache = null,
        array $scopes = [],
        ClientAuthentication $authentication = ClientAuthentication::ClientSecretBasic,
    ): ManagementClient {
        return new ManagementClient($baseUrl, $this->credentials($cache, $scopes, $authentication));
    }

    /** @param list<string> $scopes */
    private function credentials(
        ?CacheInterface $cache = null,
        array $scopes = [],
        ClientAuthentication $authentication = ClientAuthentication::ClientSecretBasic,
        Environment $environment = Environment::Production,
    ): ClientCredentials {
        return new ClientCredentials(
            $this->discovery($cache, $environment),
            self::AUDIENCE,
            self::CLIENT_ID,
            self::SECRET,
            $authentication,
            $scopes,
        );
    }

    private function discovery(
        ?CacheInterface $cache = null,
        Environment $environment = Environment::Production,
    ): Discovery {
        $factory = new Psr17Factory();

        return new Discovery(
            Issuer::fromUrl(self::ISSUER, $environment),
            $this->http,
            $factory,
            $factory,
            $cache,
            $this->clock,
            $this->logger,
        );
    }

    /** The token endpoint answering `token-1`, `token-2`… each for \$seconds. */
    private function tokens(int $seconds): void
    {
        $answers = [];
        for ($n = 1; $n <= 5; ++$n) {
            $answers[] = $this->http->json([
                'access_token' => "token-$n",
                'token_type' => 'Bearer',
                'expires_in' => $seconds,
            ]);
        }
        $this->http->answer(self::TOKEN, ...$answers);
    }

    private function page(): ResponseInterface
    {
        return $this->http->json(['items' => [], 'total' => 0, 'page' => 1, 'per_page' => 50]);
    }

    private function bearerError(string $code, string $more = ''): ResponseInterface
    {
        return $this->http->json(
            ['error' => $code],
            ['WWW-Authenticate' => 'Bearer error="' . $code . '"' . $more],
            StatusCodeInterface::STATUS_UNAUTHORIZED,
        );
    }

    /** @param array<string, string> $headers */
    private function problem(int $status, array $headers = []): ResponseInterface
    {
        return $this->http->raw(
            (string) json_encode(['type' => 'about:blank', 'title' => 'No', 'status' => $status, 'detail' => 'No.']),
            $headers + ['Content-Type' => 'application/problem+json'],
            $status,
        );
    }

    /** @return list<RequestInterface> */
    private function sentTo(string $url): array
    {
        $sent = [];
        foreach ($this->http->requests as $request) {
            if ((string) $request->getUri() === $url) {
                $sent[] = $request;
            }
        }

        return $sent;
    }

    /** @param Closure(): mixed $call */
    private function refusal(Closure $call): ManagementError
    {
        try {
            $call();
        } catch (ManagementError $error) {
            return $error;
        }
        self::fail('The call succeeded.');
    }

    /** @return array<array-key, mixed> */
    private static function form(RequestInterface $request): array
    {
        parse_str((string) $request->getBody(), $form);

        return $form;
    }

    /** @return resource a stream that cannot be rewound */
    private static function unseekable()
    {
        $output = fopen('php://output', 'w');
        self::assertIsResource($output);

        return $output;
    }
}
