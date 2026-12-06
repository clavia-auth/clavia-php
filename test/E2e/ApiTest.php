<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\E2e;

use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use GuzzleHttp\Client;
use Override;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use RuntimeException;

use function array_map;
use function base64_encode;
use function bin2hex;
use function explode;
use function hash;
use function http_build_query;
use function implode;
use function is_array;
use function is_string;
use function json_decode;
use function json_encode;
use function parse_str;
use function parse_url;
use function preg_match;
use function random_bytes;
use function rtrim;
use function sprintf;
use function str_starts_with;
use function strtr;
use function urlencode;

use const JSON_THROW_ON_ERROR;
use const PHP_URL_QUERY;

/**
 * Clavia\Sdk\Api against Clavia as it is deployed (clavia's test/e2e stack; test/E2e/README.md): the example API of
 * examples/api, run as its own processes, accepts what Clavia issues and refuses what it must, each with its
 * challenge, as clavia-js-core's examples/api does. Nothing here is faked; what it registers is named by its run.
 */
final class ApiTest extends TestCase
{
    private const string MULTI_FACTOR = 'http://schemas.openid.net/pape/policies/2007/06/multi-factor';
    private const string REDIRECT_URI = 'https://app.clavia.test/callback';

    private static Stack $stack;
    private static Browser $browser;
    private static ?Management $management = null;
    /** @var list<ExampleApi> what to stop at the end, however far the setup went */
    private static array $examples = [];
    private static string $run;
    private static string $jwtApi;
    private static string $opaqueApi;
    private static string $stepUpApi;
    private static string $stepUpApiId;
    /** @var array{string, string} */
    private static array $machine;
    /** @var array{string, string} */
    private static array $dpopMachine;
    private static ExampleApi $jwtExample;
    private static ExampleApi $opaqueExample;
    private static ExampleApi $stepUpExample;
    private static Prover $prover;

    #[Override]
    public static function setUpBeforeClass(): void
    {
        self::$stack = Stack::fromEnvironment();
        self::$browser = new Browser(self::$stack);
        $management = new Management(self::$stack, self::$browser);
        self::$management = $management;
        self::$run = bin2hex(random_bytes(4));
        $domain = Stack::DOMAIN;
        self::$jwtApi = sprintf('https://jwt-%s.php-api.%s', self::$run, $domain);
        self::$opaqueApi = sprintf('https://opaque-%s.php-api.%s', self::$run, $domain);
        self::$stepUpApi = sprintf('https://step-up-%s.php-api.%s', self::$run, $domain);

        $management->resourceServer(self::$jwtApi, 'jwt', 'PHP API e2e jwt ' . self::$run);
        $management->resourceServer(self::$opaqueApi, 'opaque', 'PHP API e2e opaque ' . self::$run);
        self::$stepUpApiId = $management->resourceServer(self::$stepUpApi, 'jwt', 'PHP API e2e step-up ' . self::$run);
        self::$machine = $management->machineClient('PHP API e2e ' . self::$run, false);
        self::$dpopMachine = $management->machineClient('PHP API e2e DPoP ' . self::$run, true);
        // Reading only: writing reports is never granted, so the route that writes them refuses.
        $management->grant(self::$machine[0], self::$jwtApi, 'read:reports');
        $management->grant(self::$machine[0], self::$opaqueApi, 'read:reports');
        $management->grant(self::$dpopMachine[0], self::$jwtApi, 'read:reports');
        self::$prover = new Prover();

        self::$examples[] = self::$jwtExample = new ExampleApi(self::$stack, self::$jwtApi);
        self::$examples[] = self::$opaqueExample = new ExampleApi(self::$stack, self::$opaqueApi, [
            'CLAVIA_API_CLIENT_ID' => self::$machine[0],
            'CLAVIA_API_CLIENT_SECRET' => self::$machine[1],
        ]);
        self::$examples[] = self::$stepUpExample = new ExampleApi(self::$stack, self::$stepUpApi);
    }

    #[Override]
    public static function tearDownAfterClass(): void
    {
        foreach (self::$examples as $example) {
            $example->stop();
        }
        self::$management?->cleanUp();
    }

    public function testAJwtAccessTokenIsAcceptedVerifiedHere(): void
    {
        $answer = $this->call(self::$jwtExample, 'Bearer ' . $this->machineToken(self::$machine, self::$jwtApi));

        self::assertSame(StatusCodeInterface::STATUS_OK, $answer->getStatusCode(), $this->explain($answer));
        self::assertSame([
            'sub' => null,
            'clientId' => self::$machine[0],
            'scopes' => ['read:reports'],
            'checkedBy' => 'jwt',
            'bound' => false,
            'acr' => null,
        ], self::json($answer));
    }

    public function testAnOpaqueTokenIsAcceptedByIntrospectionAndRefusedOnceRevoked(): void
    {
        $opaque = $this->machineToken(self::$machine, self::$opaqueApi);

        $answer = $this->call(self::$opaqueExample, 'Bearer ' . $opaque);
        self::assertSame(StatusCodeInterface::STATUS_OK, $answer->getStatusCode(), $this->explain($answer));
        self::assertSame('introspection', self::json($answer)['checkedBy'] ?? null);

        $revoke = self::$stack->authUrl('/oauth2/revoke');
        $revoked = self::$browser->request(RequestMethodInterface::METHOD_POST, $revoke, [
            'headers' => ['Authorization' => self::basic(self::$machine)],
            'form_params' => ['token' => $opaque],
        ]);
        self::assertSame(StatusCodeInterface::STATUS_OK, $revoked->getStatusCode());
        $refused = $this->call(self::$opaqueExample, 'Bearer ' . $opaque);
        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $refused->getStatusCode());
        self::assertStringContainsString('error="invalid_token"', $refused->getHeaderLine('WWW-Authenticate'));
    }

    public function testADpopBoundTokenIsAcceptedWithItsProofAndRefusedReplayedOrAsBearer(): void
    {
        $bound = $this->machineToken(self::$dpopMachine, self::$jwtApi, self::$prover);
        $proof = self::$prover->proof(RequestMethodInterface::METHOD_GET, self::$jwtExample->url . '/reports', $bound);

        $answer = $this->call(self::$jwtExample, 'DPoP ' . $bound, ['DPoP' => $proof]);
        self::assertSame(StatusCodeInterface::STATUS_OK, $answer->getStatusCode(), $this->explain($answer));
        self::assertSame(true, self::json($answer)['bound'] ?? null);

        $replayed = $this->call(self::$jwtExample, 'DPoP ' . $bound, ['DPoP' => $proof]);
        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $replayed->getStatusCode());
        self::assertMatchesRegularExpression(
            '/^DPoP error="invalid_dpop_proof", algs="/',
            $replayed->getHeaderLine('WWW-Authenticate'),
        );

        $asBearer = $this->call(self::$jwtExample, 'Bearer ' . $bound);
        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $asBearer->getStatusCode());
        self::assertMatchesRegularExpression(
            '/^DPoP error="invalid_token"/',
            $asBearer->getHeaderLine('WWW-Authenticate'),
        );
    }

    public function testAnEd25519BoundTokenIsUsedWithEd25519AndEdDsaProofsFromTheSameKey(): void
    {
        // Clavia binds the token to the key of an Ed25519 proof (RFC 9864 §2.2); a client still naming its key EdDSA
        // (RFC 8037 §3.1, deprecated by RFC 9864 §4.1.2) uses it too, the thumbprint being the same (RFC 9864 §5).
        $prover = Prover::edwards();
        $bound = $this->machineToken(self::$dpopMachine, self::$jwtApi, $prover);
        $url = self::$jwtExample->url . '/reports';

        foreach (['Ed25519', 'EdDSA'] as $alg) {
            $proof = $prover->proof(RequestMethodInterface::METHOD_GET, $url, $bound, alg: $alg);

            $answer = $this->call(self::$jwtExample, 'DPoP ' . $bound, ['DPoP' => $proof]);
            self::assertSame(
                StatusCodeInterface::STATUS_OK,
                $answer->getStatusCode(),
                $alg . ': ' . $this->explain($answer),
            );
            self::assertSame(true, self::json($answer)['bound'] ?? null);
        }
    }

    public function testATokenForAnotherApiAndATamperedOneAreRefused(): void
    {
        $forOther = $this->call(self::$jwtExample, 'Bearer ' . $this->machineToken(self::$machine, self::$opaqueApi));
        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $forOther->getStatusCode());
        self::assertStringContainsString('error="invalid_token"', $forOther->getHeaderLine('WWW-Authenticate'));

        $parts = explode('.', $this->machineToken(self::$machine, self::$jwtApi));
        [$header, $signature] = [$parts[0], $parts[2] ?? ''];
        $claims = self::base64Url(json_encode(['sub' => 'usr_admin', 'aud' => self::$jwtApi], JSON_THROW_ON_ERROR));
        $tampered = $this->call(self::$jwtExample, 'Bearer ' . $header . '.' . $claims . '.' . $signature);
        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $tampered->getStatusCode());
    }

    public function testAScopeTheTokenLacksIsForbiddenAndNamed(): void
    {
        $token = $this->machineToken(self::$machine, self::$jwtApi);

        $answer = $this->call(self::$jwtExample, 'Bearer ' . $token, method: RequestMethodInterface::METHOD_POST);

        self::assertSame(StatusCodeInterface::STATUS_FORBIDDEN, $answer->getStatusCode(), $this->explain($answer));
        self::assertStringContainsString(
            'error="insufficient_scope", scope="write:reports"',
            $answer->getHeaderLine('WWW-Authenticate'),
        );
    }

    public function testNoCredentialsAreChallengedNamingTheMetadataWhichIsServed(): void
    {
        $answer = $this->call(self::$jwtExample, null);

        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $answer->getStatusCode());
        $challenge = $answer->getHeaderLine('WWW-Authenticate');
        self::assertStringNotContainsString('error=', $challenge);
        self::assertSame(1, preg_match('/resource_metadata="([^"]+)"/', $challenge, $match));
        $metadata = (new Client(['http_errors' => false]))->get($match[1]);
        self::assertSame([
            'resource' => self::$jwtExample->url,
            'authorization_servers' => [Stack::ISSUER],
            'scopes_supported' => ['read:reports', 'write:reports'],
            'bearer_methods_supported' => ['header'],
            'dpop_signing_alg_values_supported' => ['ES256', 'Ed25519', 'EdDSA', 'RS256'],
        ], self::json($metadata));
    }

    public function testAPersonsOneFactorTokenIsAskedToStepUpOnceTheApiRequiresMfa(): void
    {
        // A person signs in with a password while the API asks no second factor; then the API is set to require
        // one. The token they hold is good for reading, and refused where the API wants the multi-factor level,
        // with the acr_values the client must come back with (RFC 9470 §3).
        $token = $this->personToken(self::$stepUpApi, self::$stepUpApiId);
        self::management()->requireMfa(self::$stepUpApiId, 'required');

        $read = $this->call(self::$stepUpExample, 'Bearer ' . $token);
        self::assertSame(StatusCodeInterface::STATUS_OK, $read->getStatusCode(), $this->explain($read));
        self::assertIsString(self::json($read)['sub'] ?? null);
        self::assertNull(self::json($read)['acr'] ?? null);

        $export = $this->call(self::$stepUpExample, 'Bearer ' . $token, path: '/exports');
        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $export->getStatusCode());
        self::assertStringContainsString(
            'Bearer error="insufficient_user_authentication", acr_values="' . self::MULTI_FACTOR . '"',
            $export->getHeaderLine('WWW-Authenticate'),
        );
    }

    /**
     * An access token by the client credentials grant, for \$audience. With a prover, the request carries a proof,
     * and a `use_dpop_nonce` answer (RFC 9449 §8) is followed once.
     *
     * @param array{string, string} $client
     */
    private function machineToken(array $client, string $audience, ?Prover $prover = null): string
    {
        $endpoint = self::$stack->authUrl('/oauth2/token');
        $ask = function (?string $nonce) use ($client, $audience, $prover, $endpoint): ResponseInterface {
            $headers = ['Authorization' => self::basic($client)];
            if ($prover !== null) {
                $headers['DPoP'] = $prover->proof(RequestMethodInterface::METHOD_POST, $endpoint, nonce: $nonce);
            }

            return self::$browser->request(RequestMethodInterface::METHOD_POST, $endpoint, [
                'headers' => $headers,
                'form_params' => ['grant_type' => 'client_credentials', 'audience' => $audience],
            ]);
        };
        $answer = $ask(null);
        $nonce = $answer->getHeaderLine('DPoP-Nonce');
        if ($answer->getStatusCode() === StatusCodeInterface::STATUS_BAD_REQUEST && $nonce !== '') {
            $answer = $ask($nonce);
        }

        return self::accessToken($answer);
    }

    /**
     * A person's access token for \$audience, from a sign-in with a password alone: through Clavia's own login page,
     * as a browser without JavaScript goes, then the code redeemed with its verifier (as clavia's SignInContext).
     */
    private function personToken(string $audience, string $resourceServerId): string
    {
        $management = self::management();
        $email = sprintf('php-e2e-%s@%s', bin2hex(random_bytes(6)), Stack::DOMAIN);
        $password = 'pw-' . bin2hex(random_bytes(12));
        $userId = $management->person($email, $password);
        $management->giveRole('PHP API e2e readers ' . self::$run, $resourceServerId, 'read:reports', $userId);
        $clientId = $management->application('PHP API e2e app ' . self::$run, self::REDIRECT_URI);

        $browser = new Browser(self::$stack);
        $verifier = self::base64Url(random_bytes(48));
        $state = bin2hex(random_bytes(8));
        $authorize = self::$stack->authUrl('/oauth2/authorize?' . http_build_query([
            'response_type' => 'code',
            'client_id' => $clientId,
            'redirect_uri' => self::REDIRECT_URI,
            'audience' => $audience,
            'scope' => 'openid read:reports',
            'state' => $state,
            'nonce' => bin2hex(random_bytes(8)),
            'code_challenge' => self::base64Url(hash('sha256', $verifier, true)),
            'code_challenge_method' => 'S256',
        ]));
        $browser->request(RequestMethodInterface::METHOD_GET, $authorize);
        $toTheApplication = static fn (string $target): bool => str_starts_with($target, self::REDIRECT_URI);
        $page = $browser->follow($toTheApplication);
        $html = (string) $page->getBody();
        if (preg_match('/name="csrf_token" value="([^"]+)"/', $html, $csrf) !== 1) {
            throw new RuntimeException(
                'No login page: ' . $page->getStatusCode() . ' ' . $page->getHeaderLine('Location'),
            );
        }
        preg_match('/name="state" value="([^"]*)"/', $html, $handle);
        $browser->request(RequestMethodInterface::METHOD_POST, self::$stack->authUrl('/auth/login'), [
            'form_params' => [
                'email' => $email,
                'password' => $password,
                'csrf_token' => $csrf[1],
                'state' => $handle[1] ?? '',
            ],
        ]);
        $browser->follow($toTheApplication);
        $location = $browser->location();
        if (!str_starts_with($location, self::REDIRECT_URI . '?')) {
            throw new RuntimeException('Not sent back to the application: ' . $location);
        }
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);
        self::assertSame($state, $query['state'] ?? null);
        $code = $query['code'] ?? null;
        self::assertIsString($code);

        $endpoint = self::$stack->authUrl('/oauth2/token');

        return self::accessToken($browser->request(RequestMethodInterface::METHOD_POST, $endpoint, [
            'form_params' => [
                'grant_type' => 'authorization_code',
                'client_id' => $clientId,
                'redirect_uri' => self::REDIRECT_URI,
                'code' => $code,
                'code_verifier' => $verifier,
            ],
        ]));
    }

    /** @param array<string, string> $headers */
    private function call(
        ExampleApi $example,
        ?string $authorization,
        array $headers = [],
        string $method = RequestMethodInterface::METHOD_GET,
        string $path = '/reports',
    ): ResponseInterface {
        if ($authorization !== null) {
            $headers['Authorization'] = $authorization;
        }

        return (new Client(['http_errors' => false, 'timeout' => 20]))->request($method, $example->url . $path, [
            'headers' => $headers,
        ]);
    }

    private static function management(): Management
    {
        return self::$management ?? throw new RuntimeException('The setup did not reach the Management API.');
    }

    private function explain(ResponseInterface $answer): string
    {
        return sprintf(
            '%d %s %s | the example API wrote: %s',
            $answer->getStatusCode(),
            $answer->getHeaderLine('WWW-Authenticate'),
            (string) $answer->getBody(),
            implode(' | ', array_map(static fn (ExampleApi $example): string => $example->output(), self::$examples)),
        );
    }

    /** @return array<array-key, mixed> */
    private static function json(ResponseInterface $response): array
    {
        /** @var mixed $decoded */
        $decoded = json_decode((string) $response->getBody(), true, 16, JSON_THROW_ON_ERROR);

        return is_array($decoded) ? $decoded : [];
    }

    private static function accessToken(ResponseInterface $answer): string
    {
        $body = self::json($answer);
        $token = $body['access_token'] ?? null;
        if ($answer->getStatusCode() !== StatusCodeInterface::STATUS_OK || !is_string($token)) {
            throw new RuntimeException(
                'The token endpoint answered ' . $answer->getStatusCode() . ': ' . (string) $answer->getBody(),
            );
        }

        return $token;
    }

    /** @param array{string, string} $client */
    private static function basic(array $client): string
    {
        return 'Basic ' . base64_encode(urlencode($client[0]) . ':' . urlencode($client[1]));
    }

    private static function base64Url(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }
}
