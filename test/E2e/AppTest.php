<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\E2e;

use Clavia\Sdk\Application\Handle;
use Clavia\Sdk\Application\Session;
use Clavia\Sdk\Application\SessionKeys;
use Clavia\Sdk\Application\Settings;
use Clavia\Sdk\Application\TokenSet;
use Clavia\Sdk\Internal\Base64Url;
use Clavia\Sdk\Internal\Sealing;
use Clavia\Sdk\Redis\RedisSessionStore;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use GuzzleHttp\Client;
use GuzzleHttp\Promise\Utils;
use Override;
use PHPUnit\Framework\Attributes\Depends;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Redis;
use RuntimeException;

use function array_fill;
use function array_filter;
use function array_keys;
use function array_map;
use function array_unique;
use function array_values;
use function bin2hex;
use function count;
use function explode;
use function implode;
use function in_array;
use function is_array;
use function is_string;
use function json_decode;
use function parse_str;
use function parse_url;
use function random_bytes;
use function range;
use function rawurlencode;
use function sprintf;
use function str_starts_with;
use function time;
use function usleep;

use const JSON_THROW_ON_ERROR;
use const PHP_URL_QUERY;

/**
 * The example application of examples/app against Clavia as it is deployed (clavia's `docs/design/sdks.md` §8, §9
 * slice 10), as clavia-js-core's `test/e2e/sign-in.test.ts` and `back-channel-logout-and-step-up.test.ts` do for its
 * own: run as its own processes under PHP's built-in server, and driven over HTTP through Clavia's own pages, as a
 * browser without JavaScript (the maintainer's decision on clavia-auth/clavia-php#2, as clavia's Behat suite).
 *
 * It signs in; refreshes an access token past its lifetime; makes one refresh for twenty calls at once across two
 * processes, and the session survives; signs out at Clavia; ends the session when an operator ends the person's at
 * Clavia (back-channel logout); steps up when an API whose `mfa_policy` is `required` asks for a second factor,
 * setting up an authenticator app for a person of its own; and, with DPoP on, signs in, refreshes and calls userinfo
 * through `send()` with tokens bound to the session's key, which Clavia refuses as `Bearer`.
 */
final class AppTest extends TestCase
{
    private const string MULTI_FACTOR = 'http://schemas.openid.net/pape/policies/2007/06/multi-factor';
    private const string SESSION_COOKIE = 'clavia_session';
    private const string ATTEMPT_COOKIE = 'clavia_tx';
    private const int PARALLEL = 20;

    private static Stack $stack;
    private static ?Management $management = null;
    private static string $run;
    private static string $sessionKey;
    private static Redis $redis;

    /** @var list<ExampleApp|ExampleApi> */
    private static array $examples = [];

    /** The application of the sign-in tests, at this URL, in two processes: the first and the second. */
    private static string $appUrl;
    private static ExampleApp $first;
    private static ExampleApp $second;
    private static Browser $browser;
    private static Someone $ada;

    /** The handle the browser holds once signed in. */
    private static string $handle = '';

    #[Override]
    public static function setUpBeforeClass(): void
    {
        self::$stack = Stack::fromEnvironment();
        self::$run = bin2hex(random_bytes(4));
        self::$management = new Management(self::$stack, new Browser(self::$stack));
        self::$sessionKey = SessionKeys::generate();
        [$host, $port] = explode(':', self::$stack->redis, 2) + [1 => '6379'];
        self::$redis = new Redis();
        self::$redis->connect($host, (int) $port, 2.0);

        $port = BuiltInServer::freePort();
        $frontPort = BuiltInServer::freePort();
        self::$appUrl = sprintf('http://localhost:%d', $port);
        // Clavia's containers reach this machine as app.clavia.test (test/E2e/compose.override.yaml), over https.
        $backChannel = sprintf('https://app.%s:%d/auth/backchannel-logout', Stack::DOMAIN, $frontPort);
        [$clientId, $secret] = self::management()
            ->webApplication('PHP app e2e ' . self::$run, self::$appUrl, $backChannel);
        $settings = [
            'CLAVIA_CLIENT_ID' => $clientId,
            'CLAVIA_CLIENT_SECRET' => $secret,
            'CLAVIA_SESSION_KEY' => self::$sessionKey,
        ];
        // Two processes of one application: the same client, the same Redis, the same session key.
        self::$examples[] = self::$first = new ExampleApp(self::$stack, self::$appUrl, $port, $settings, $frontPort);
        self::$examples[] = self::$second = new ExampleApp(
            self::$stack,
            self::$appUrl,
            BuiltInServer::freePort(),
            $settings,
        );
        self::$browser = new Browser(self::$stack, [self::$appUrl]);
        self::$ada = self::person();
    }

    #[Override]
    public static function tearDownAfterClass(): void
    {
        foreach (self::$examples as $example) {
            $example->stop();
        }
        self::$management?->cleanUp();
    }

    public function testSignsInThroughClaviasOwnPagesAndLandsBackSignedIn(): void
    {
        $home = self::$browser->request(RequestMethodInterface::METHOD_GET, self::$appUrl . '/');
        self::assertStringContainsString('Signed out.', (string) $home->getBody());

        [$begin, $callback] = $this->signIn(self::$browser, self::$appUrl, self::$ada);

        // The attempt binds this browser for ten minutes; once back, it goes, and the session's handle comes.
        self::assertMatchesRegularExpression(
            '/^clavia_tx=[A-Za-z0-9_-]{43}; Path=\/; Max-Age=600; HttpOnly; SameSite=Lax$/D',
            self::setCookie($begin, self::ATTEMPT_COOKIE),
        );
        self::assertSame(
            'clavia_tx=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax',
            self::setCookie($callback, self::ATTEMPT_COOKIE),
        );
        self::assertMatchesRegularExpression(
            '/^clavia_session=[A-Za-z0-9_-]{43}; Path=\/; Max-Age=' . Settings::DEFAULT_ABSOLUTE_LIFETIME
            . '; HttpOnly; SameSite=Lax$/D',
            self::setCookie($callback, self::SESSION_COOKIE),
        );
        self::$handle = (string) self::$browser->cookie(self::SESSION_COOKIE, self::$appUrl);

        $home = self::$browser->request(RequestMethodInterface::METHOD_GET, self::$appUrl . '/');
        self::assertStringContainsString('Signed in as <strong>' . self::$ada->name, (string) $home->getBody());
    }

    #[Depends('testSignsInThroughClaviasOwnPagesAndLandsBackSignedIn')]
    public function testRefreshesAnAccessTokenPastItsLifetimeAgainstTheRealServer(): void
    {
        $before = $this->token(self::$first, self::$handle);
        self::assertTrue($before['signedIn'], $this->explain());
        self::assertSame($before, $this->token(self::$first, self::$handle), 'not refreshed before it is due');

        $this->expireAccessToken(self::$handle);
        $after = $this->token(self::$first, self::$handle);

        self::assertTrue($after['signedIn'], $this->explain());
        self::assertNotSame($before['fingerprint'] ?? null, $after['fingerprint'] ?? null);
    }

    #[Depends('testRefreshesAnAccessTokenPastItsLifetimeAgainstTheRealServer')]
    public function testTwentyCallsAtOnceAcrossTwoProcessesMakeOneRefreshAndTheSessionSurvives(): void
    {
        $before = $this->token(self::$first, self::$handle);
        $this->expireAccessToken(self::$handle);

        $client = new Client(['http_errors' => false, 'timeout' => 60]);
        /** @var list<ResponseInterface> $calls */
        $calls = Utils::all(array_map(
            static fn (int $call) => $client->getAsync(
                ($call % 2 === 0 ? self::$first : self::$second)->url . '/token',
                ['headers' => ['Cookie' => self::SESSION_COOKIE . '=' . self::$handle]],
            ),
            range(1, self::PARALLEL),
        ))->wait();
        $statuses = array_map(static fn (ResponseInterface $call): int => $call->getStatusCode(), $calls);
        self::assertSame(array_fill(0, self::PARALLEL, StatusCodeInterface::STATUS_OK), $statuses, $this->explain());
        $tokens = array_map(self::json(...), $calls);

        // A second refresh would hand out a second token; a replay would end the session (signedIn: false).
        self::assertCount(self::PARALLEL, array_filter($tokens, static fn (array $token): bool => $token['signedIn']));
        $fingerprints = array_map(static fn (array $token): string => $token['fingerprint'] ?? '', $tokens);
        self::assertCount(1, array_unique($fingerprints), 'one refresh: every call took the same token');
        self::assertNotSame($before['fingerprint'] ?? null, $fingerprints[0]);

        // The refresh token family is still good: Clavia revokes all of it when one is presented twice.
        $this->expireAccessToken(self::$handle);
        $again = $this->token(self::$second, self::$handle);
        self::assertTrue($again['signedIn'], $this->explain());
        self::assertNotSame($fingerprints[0], $again['fingerprint'] ?? null);
    }

    #[Depends('testTwentyCallsAtOnceAcrossTwoProcessesMakeOneRefreshAndTheSessionSurvives')]
    public function testSignsOutAtClaviaTooAndTheOldSessionCookieOpensNothing(): void
    {
        $cookie = ['Cookie' => self::SESSION_COOKIE . '=' . self::$handle];
        // A sign-out another site's page could post is refused: it is not this application's origin.
        $forged = (new Client(['http_errors' => false]))->post(self::$appUrl . '/auth/sign-out', [
            'headers' => $cookie + ['Origin' => 'https://elsewhere.example'],
        ]);
        self::assertSame(StatusCodeInterface::STATUS_FORBIDDEN, $forged->getStatusCode());
        self::assertTrue($this->token(self::$first, self::$handle)['signedIn']);

        $signOut = self::$browser->request(RequestMethodInterface::METHOD_POST, self::$appUrl . '/auth/sign-out', [
            'headers' => ['Origin' => self::$appUrl],
        ]);
        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $signOut->getStatusCode());
        self::assertSame(
            'clavia_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax',
            self::setCookie($signOut, self::SESSION_COOKIE),
        );
        $endSession = self::$browser->location();
        self::assertStringStartsWith(Stack::ISSUER . '/', $endSession);
        parse_str((string) parse_url($endSession, PHP_URL_QUERY), $sent);
        self::assertSame(self::$appUrl . '/', $sent['post_logout_redirect_uri'] ?? null);

        // Back from Clavia's end-session endpoint with the `state` sent there (RP-Initiated Logout 1.0 §3).
        $back = (new ClaviaPages(self::$browser))->until(self::$appUrl, self::$ada);
        self::assertStringStartsWith(self::$appUrl . '/', $back);
        parse_str((string) parse_url($back, PHP_URL_QUERY), $returned);
        self::assertSame($sent['state'] ?? null, $returned['state'] ?? null);
        $home = self::$browser->request(RequestMethodInterface::METHOD_GET, $back);
        self::assertStringContainsString('Signed out.', (string) $home->getBody());
        self::assertSame(['signedIn' => false], $this->token(self::$first, self::$handle));

        // And Clavia's session is gone too: a new sign-in asks for the password again.
        $pages = new ClaviaPages(self::$browser);
        self::$browser->request(RequestMethodInterface::METHOD_GET, self::$appUrl . '/auth/sign-in?return_to=/');
        $pages->until(self::$appUrl, self::$ada);
        self::assertSame('/auth/login', $pages->answered[0] ?? null);
    }

    public function testAnOperatorEndingThePersonsSessionsAtClaviaEndsTheApplicationsToo(): void
    {
        $who = self::person();
        $browser = new Browser(self::$stack, [self::$appUrl]);
        $this->signIn($browser, self::$appUrl, $who);
        $handle = (string) $browser->cookie(self::SESSION_COOKIE, self::$appUrl);
        self::assertTrue($this->token(self::$first, $handle)['signedIn'], $this->explain());

        self::management()->endSessions($who->id);

        // The logout token is posted once Clavia has answered, to the https front: the session ends a moment later.
        $deadline = time() + 20;
        while ($this->token(self::$first, $handle)['signedIn'] && time() < $deadline) {
            usleep(500_000);
        }
        self::assertSame(['signedIn' => false], $this->token(self::$first, $handle), $this->explain());
    }

    public function testStepsUpWhenAnApiWhoseMfaPolicyIsRequiredAsksForASecondFactor(): void
    {
        $management = self::management();
        $audience = sprintf('https://step-up-%s.php-app.%s', self::$run, Stack::DOMAIN);
        $apiId = $management->resourceServer($audience, 'jwt', 'PHP app e2e step-up ' . self::$run);
        self::$examples[] = $api = new ExampleApi(self::$stack, $audience);
        $who = self::person();
        $management->giveRole('PHP app e2e readers ' . self::$run, $apiId, 'read:reports', $who->id);

        $port = BuiltInServer::freePort();
        $appUrl = sprintf('http://localhost:%d', $port);
        [$clientId, $secret] = $management->webApplication('PHP app e2e step-up ' . self::$run, $appUrl);
        self::$examples[] = new ExampleApp(self::$stack, $appUrl, $port, [
            'CLAVIA_CLIENT_ID' => $clientId,
            'CLAVIA_CLIENT_SECRET' => $secret,
            'CLAVIA_SESSION_KEY' => SessionKeys::generate(),
            'CLAVIA_AUDIENCE' => $audience,
            'CLAVIA_SCOPES' => 'openid profile email read:reports',
            // Its exports take a sign-in with a second factor (RFC 9470).
            'CLAVIA_EXAMPLE_API' => $api->url . '/exports',
        ]);

        // /api needs a person: without a session, RequireSession sends the browser to sign in, and back.
        $anonymous = (new Client(['http_errors' => false, 'allow_redirects' => false]))->get($appUrl . '/api');
        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $anonymous->getStatusCode());
        self::assertSame($appUrl . '/auth/sign-in?return_to=%2Fapi', $anonymous->getHeaderLine('Location'));

        // One factor at sign-in, while the API asks for no more; then its policy becomes `required`.
        $browser = new Browser(self::$stack, [$appUrl]);
        $this->signIn($browser, $appUrl, $who);
        $oneFactor = (string) $browser->cookie(self::SESSION_COOKIE, $appUrl);
        $management->requireMfa($apiId, 'required');

        // The API refuses the one-factor token (insufficient_user_authentication): the application sends the
        // browser to sign in again with the acr_values the API named, and Clavia asks for the missing factor only.
        $refused = $browser->request(RequestMethodInterface::METHOD_GET, $appUrl . '/api');
        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $refused->getStatusCode(), $this->explain());
        self::assertSame(
            $appUrl . '/auth/sign-in?acr_values=' . rawurlencode(self::MULTI_FACTOR) . '&return_to=%2Fapi',
            $refused->getHeaderLine('Location'),
        );
        $browser->request(RequestMethodInterface::METHOD_GET, $browser->location());
        $pages = new ClaviaPages($browser);
        $callback = $pages->until($appUrl, $who);
        self::assertNotContains('/auth/login', $pages->answered, 'Clavia asked for the password again');
        self::assertContains('/auth/mfa/enroll/confirm', $pages->answered, 'an authenticator app was set up');

        $back = $browser->request(RequestMethodInterface::METHOD_GET, $callback);
        self::assertSame($appUrl . '/api', $back->getHeaderLine('Location'), $this->explain());
        $answer = $browser->request(RequestMethodInterface::METHOD_GET, $appUrl . '/api');
        self::assertStringContainsString('The API answered 200.', (string) $answer->getBody(), $this->explain());
        // The stepped-up session replaced the one-factor one.
        self::assertNotSame($oneFactor, $browser->cookie(self::SESSION_COOKIE, $appUrl));
        self::assertNull((new RedisSessionStore(self::$redis))->read(self::digest($oneFactor)));
    }

    /**
     * DPoP, as clavia-js-core's `test/e2e/dpop.test.ts`: a client registered with `dpop_bound_access_tokens`, whose
     * every token request Clavia refuses without a proof, signs in with `dpop` on, calls userinfo through `send()`
     * with its bound token (`/api`), refreshes, and calls it again; the token sent as `Bearer` is refused each time.
     */
    public function testSignsInRefreshesAndCallsUserinfoWithATokenBoundToTheSessionsKey(): void
    {
        $management = self::management();
        $port = BuiltInServer::freePort();
        $appUrl = sprintf('http://localhost:%d', $port);
        $sessionKey = SessionKeys::generate();
        [$clientId, $secret] = $management->webApplication('PHP app e2e DPoP ' . self::$run, $appUrl, dpop: true);
        $stack = new Browser(self::$stack);
        $document = $stack->request(
            RequestMethodInterface::METHOD_GET,
            Stack::ISSUER . '/.well-known/openid-configuration',
        );
        /** @var mixed $discovery */
        $discovery = json_decode((string) $document->getBody(), true, 16, JSON_THROW_ON_ERROR);
        /** @var mixed $userinfo */
        $userinfo = is_array($discovery) ? ($discovery['userinfo_endpoint'] ?? null) : null;
        if (!is_string($userinfo)) {
            throw new RuntimeException('Discovery names no userinfo endpoint.');
        }
        self::$examples[] = new ExampleApp(self::$stack, $appUrl, $port, [
            'CLAVIA_CLIENT_ID' => $clientId,
            'CLAVIA_CLIENT_SECRET' => $secret,
            'CLAVIA_SESSION_KEY' => $sessionKey,
            'CLAVIA_DPOP' => '1',
            // /api calls userinfo with the session's bound token, through send().
            'CLAVIA_EXAMPLE_API' => $userinfo,
        ]);
        $who = self::person();
        $browser = new Browser(self::$stack, [$appUrl]);

        $this->signIn($browser, $appUrl, $who);
        $handle = (string) $browser->cookie(self::SESSION_COOKIE, $appUrl);
        $before = $this->stored($sessionKey, $handle)->tokens;
        self::assertNotNull($before->dpopKey, 'the session holds its key');
        self::assertBound($before);

        $api = $browser->request(RequestMethodInterface::METHOD_GET, $appUrl . '/api');
        self::assertStringContainsString('The API answered 200.', (string) $api->getBody(), $this->explain());
        $bearer = $stack->request(RequestMethodInterface::METHOD_GET, $userinfo, [
            'headers' => ['Authorization' => 'Bearer ' . $before->accessToken],
        ]);
        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $bearer->getStatusCode(), 'refused as Bearer');

        // A refresh with a proof by the same key, through send(): the new token is bound too.
        $this->expireAccessToken($handle, $sessionKey);
        $api = $browser->request(RequestMethodInterface::METHOD_GET, $appUrl . '/api');
        self::assertStringContainsString('The API answered 200.', (string) $api->getBody(), $this->explain());
        $after = $this->stored($sessionKey, $handle)->tokens;
        self::assertNotSame($before->accessToken, $after->accessToken);
        self::assertSame($before->dpopKey->privateJwk(), $after->dpopKey?->privateJwk());
        self::assertBound($after);
        $bearer = $stack->request(RequestMethodInterface::METHOD_GET, $userinfo, [
            'headers' => ['Authorization' => 'Bearer ' . $after->accessToken],
        ]);
        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $bearer->getStatusCode(), 'refused as Bearer');
    }

    /**
     * Signs \$who in from the application's sign-in route, through Clavia's pages, and back to \$returnTo: the
     * sign-in's first response and the callback's.
     *
     * @return array{ResponseInterface, ResponseInterface}
     */
    private function signIn(Browser $browser, string $appUrl, Someone $who, string $returnTo = '/'): array
    {
        $begin = $browser->request(
            RequestMethodInterface::METHOD_GET,
            $appUrl . '/auth/sign-in?return_to=' . rawurlencode($returnTo),
        );
        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $begin->getStatusCode(), $this->explain());
        // Pushed (RFC 9126): the browser carries the client and the request's handle, nothing else.
        $authorize = $begin->getHeaderLine('Location');
        self::assertStringStartsWith(Stack::ISSUER . '/', $authorize);
        parse_str((string) parse_url($authorize, PHP_URL_QUERY), $query);
        self::assertSame(['client_id', 'request_uri'], array_keys($query));

        $target = (new ClaviaPages($browser))->until($appUrl, $who);
        self::assertStringStartsWith($appUrl . '/auth/callback?', $target);
        $callback = $browser->request(RequestMethodInterface::METHOD_GET, $target);
        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $callback->getStatusCode(), $this->explain());
        self::assertSame($appUrl . $returnTo, $callback->getHeaderLine('Location'));

        return [$begin, $callback];
    }

    /**
     * What `/token` answers for the session \$handle names, at one process of the application.
     *
     * @return array{signedIn: bool, fingerprint?: string}
     */
    private function token(ExampleApp $example, string $handle): array
    {
        $answer = (new Client(['http_errors' => false, 'timeout' => 20]))->get($example->url . '/token', [
            'headers' => ['Cookie' => self::SESSION_COOKIE . '=' . $handle],
        ]);
        self::assertSame(StatusCodeInterface::STATUS_OK, $answer->getStatusCode(), $this->explain());

        return self::json($answer);
    }

    /**
     * Makes the session's access token expire now, as if its lifetime had passed: the test holds the session key,
     * as the application does. Clavia's token is untouched; the refresh that follows is real.
     */
    private function expireAccessToken(string $handle, ?string $sessionKey = null): void
    {
        $keys = SessionKeys::fromKeys([$sessionKey ?? self::$sessionKey]);
        $key = self::digest($handle);
        $session = $this->stored($sessionKey ?? self::$sessionKey, $handle);
        $tokens = $session->tokens;
        $expired = $session->withTokens(TokenSet::issued(
            $tokens->accessToken,
            time() - 1,
            $tokens->refreshToken,
            $tokens->idToken,
            $tokens->scopes,
            $tokens->dpopKey,
        ));
        (new RedisSessionStore(self::$redis))
            ->save($key, Sealing::sealSession($keys, $key, $expired), Settings::DEFAULT_IDLE_LIFETIME);
    }

    /** The session \$handle names, opened with \$sessionKey: the test holds it, as the application does. */
    private function stored(string $sessionKey, string $handle): Session
    {
        $key = self::digest($handle);
        $sealed = (new RedisSessionStore(self::$redis))->read($key)
            ?? throw new RuntimeException('The session is not in Redis.');

        return Sealing::openSession(SessionKeys::fromKeys([$sessionKey]), $key, $sealed)
            ?? throw new RuntimeException('The session does not open.');
    }

    /**
     * The access token, when it is a JWT, names the session key's thumbprint as `cnf.jkt` (RFC 9449 §6.1); an opaque
     * one is shown bound by Clavia's refusal of it as `Bearer`.
     */
    private static function assertBound(TokenSet $tokens): void
    {
        $parts = explode('.', $tokens->accessToken);
        if (count($parts) !== 3) {
            return;
        }
        /** @var mixed $claims */
        $claims = json_decode((string) Base64Url::decode($parts[1]), true, 16, JSON_THROW_ON_ERROR);
        /** @var mixed $cnf */
        $cnf = is_array($claims) ? ($claims['cnf'] ?? null) : null;
        self::assertSame($tokens->dpopKey?->thumbprint(), is_array($cnf) ? ($cnf['jkt'] ?? null) : null);
    }

    /** A person who signs in with a password, under a name no other run uses; removed after the run. */
    private static function person(): Someone
    {
        $email = sprintf('php-app-e2e-%s@%s', bin2hex(random_bytes(6)), Stack::DOMAIN);
        $password = 'pw-' . bin2hex(random_bytes(12));

        return new Someone(self::management()->person($email, $password), $email, $password, Management::PERSON_NAME);
    }

    private static function digest(string $handle): string
    {
        return (Handle::fromCookie($handle) ?? throw new RuntimeException('Not a handle.'))->digest();
    }

    /** The `Set-Cookie` of \$response for the cookie \$name. */
    private static function setCookie(ResponseInterface $response, string $name): string
    {
        $found = array_values(array_filter(
            $response->getHeader('Set-Cookie'),
            static fn (string $header): bool => str_starts_with($header, $name . '='),
        ));
        self::assertCount(1, $found, sprintf('one Set-Cookie for %s: %s', $name, implode(' | ', $found)));

        return $found[0];
    }

    /** @return array{signedIn: bool, fingerprint?: string} */
    private static function json(ResponseInterface $response): array
    {
        /** @var mixed $decoded */
        $decoded = json_decode((string) $response->getBody(), true, 4, JSON_THROW_ON_ERROR);
        if (!is_array($decoded) || !in_array($decoded['signedIn'] ?? null, [true, false], true)) {
            throw new RuntimeException('/token answered: ' . (string) $response->getBody());
        }
        /** @var array{signedIn: bool, fingerprint?: string} $decoded */

        return $decoded;
    }

    private static function management(): Management
    {
        return self::$management ?? throw new RuntimeException('The setup did not reach the Management API.');
    }

    /** What the examples wrote, for a failure's message. */
    private function explain(): string
    {
        return 'the examples wrote: ' . implode(' | ', array_map(
            static fn (ExampleApp|ExampleApi $example): string => $example->output(),
            self::$examples,
        ));
    }
}
