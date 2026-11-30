<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit\Application;

use Clavia\Sdk\Test\Unit\Api\Tokens;
use Closure;
use Fiber;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\Signature\Algorithm\ES256;
use Jose\Component\Signature\Algorithm\HS256;
use Jose\Component\Signature\Algorithm\PS256;
use Jose\Component\Signature\Algorithm\RS256;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\JWSVerifier;
use Jose\Component\Signature\Serializer\CompactSerializer;
use LogicException;
use Nyholm\Psr7\Factory\Psr17Factory;
use Override;
use Psr\Clock\ClockInterface;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use RuntimeException;
use stdClass;
use Throwable;

use function abs;
use function array_filter;
use function array_key_exists;
use function base64_decode;
use function base64_encode;
use function bin2hex;
use function count;
use function explode;
use function hash;
use function http_build_query;
use function in_array;
use function is_array;
use function is_int;
use function is_string;
use function json_decode;
use function json_encode;
use function parse_str;
use function parse_url;
use function random_bytes;
use function rtrim;
use function str_contains;
use function str_starts_with;
use function strtr;
use function substr;
use function urldecode;

use const JSON_THROW_ON_ERROR;
use const JSON_UNESCAPED_SLASHES;
use const PHP_QUERY_RFC3986;
use const PHP_URL_HOST;
use const PHP_URL_PATH;
use const PHP_URL_QUERY;

/**
 * A fake OpenID Connect provider behind a PSR-18 client, as `@clavia-auth/core`'s `fakeProvider()`: discovery,
 * pushed authorization requests, the authorization endpoint (as a browser reaches it, through `authorize()`), the
 * token endpoint, userinfo, the JWKS, token revocation and an end-session endpoint (named in discovery; the browser
 * is never sent there in a test), signing with the keys of {@see Tokens}. It checks what a real one would
 * (client authentication, PKCE S256, the redirect URI, codes used once), and can be told to answer wrongly, so each
 * check the SDK makes is tested against an attack.
 *
 * And DPoP (RFC 9449), as Clavia runs it for a client registered with `dpop_bound_access_tokens`: proofs checked at
 * the pushed request, the token endpoint and userinfo ({@see FakeProvider::checkProof()}), the code bound to the key
 * of the pushed request's proof (or to `dpop_jkt`, §10), access tokens bound to the token request's key (`cnf.jkt`,
 * answered as `token_type` `DPoP`), a bound token refused as `Bearer`, and nonces demanded when the test sets one
 * (`use_dpop_nonce`, §8 and §9). Requests to {@see FakeProvider::API} go to the test's {@see FakeProvider::$api}.
 */
final class FakeProvider implements ClientInterface
{
    public const string ISSUER = 'https://auth.example.test';
    public const string CLIENT_ID = 'app';
    public const string CLIENT_SECRET = 's3cr:t&secret+';
    public const string DESCRIPTION = 'The fake provider says no.';

    public const string DISCOVERY = self::ISSUER . '/.well-known/openid-configuration';
    public const string AUTHORIZE = self::ISSUER . '/authorize';
    public const string PAR = self::ISSUER . '/oauth2/par';
    public const string TOKEN = self::ISSUER . '/oauth2/token';
    public const string USERINFO = self::ISSUER . '/userinfo';
    public const string JWKS = self::ISSUER . '/.well-known/jwks.json';
    public const string REVOKE = self::ISSUER . '/oauth2/revoke';
    public const string END_SESSION = self::ISSUER . '/logout';

    /** An API the application calls with its access token ({@see FakeProvider::$api}). */
    public const string API = 'https://api.example.test/reports';

    /** @var list<array{method: string, url: string, headers: array<array-key, array<array-key, string>>, form: array<array-key, mixed>}> */
    public array $requests = [];

    /** @var list<string> every secret, token and code it gave out, to look for in what the SDK logs and throws */
    public array $secrets = [];

    /** @var array<string, mixed> members over the next discovery document; a null removes one */
    public array $discovery = [];

    /**
     * The next ID token's tampering: `claims` and `header` over what is issued (a null removes one), and who signs
     * it: `issuer` (by default: its RSA key, RS256, the client's registered algorithm), `ec` (its EC key, ES256: an
     * algorithm the issuer's keys are for, but not the client's), `foreign` (a key published nowhere, under the
     * issuer's EC `kid`), `none`, `hmac`, or `pss` (the issuer's RSA key with PS256, which the key is not for).
     *
     * @var array{claims?: array<string, mixed>, header?: array<string, mixed>, signedWith?: string}|null
     */
    public ?array $idToken = null;

    /** @var array{keys: list<array<array-key, mixed>>}|null the JWK set it publishes, when not both its keys */
    public ?array $jwks = null;

    /** @var array<string, mixed>|null members over the next userinfo answer */
    public ?array $userinfo = null;

    /** @var array<string, mixed>|null members over the next token answer (a null removes one) */
    public ?array $tokenAnswer = null;

    /** @var array{error: string, status: int}|null the next token answer, as an OAuth 2.0 error */
    public ?array $tokenError = null;

    /** How many refresh requests reached the token endpoint, refused ones included. */
    public int $refreshes = 0;

    /** Whether a refresh gives a new refresh token and spends the one presented, as Clavia does. */
    public bool $rotateRefreshTokens = true;

    /** Whether a refresh gives a new ID token. */
    public bool $refreshIdToken = true;

    /**
     * Whether a refresh, run in a fiber, suspends it once before answering: a request in flight, while the other
     * fibers (other requests) run.
     */
    public bool $suspendRefresh = false;

    /** @var list<string> the tokens given back at the revocation endpoint (RFC 7009), in order */
    public array $revokedTokens = [];

    /** The status the next revocation is answered with, instead of `200` and an empty body; null for `200`. */
    public ?int $revocationStatus = null;

    /** @var (Closure(): void)|null called as a revocation request arrives, to see what the SDK has done by then */
    public ?Closure $onRevocation = null;

    /** @var list<string> the URLs that answer nothing, as a network down */
    public array $down = [];

    /** The status a pushed request is answered with: `201`, as RFC 9126 §2.2 says. */
    public int $parStatus = StatusCodeInterface::STATUS_CREATED;

    /** @var array<string, mixed> members over the pushed requests' answers (a null removes one) */
    public array $parAnswer = [];

    /** Whether a token request without a DPoP proof is refused (`invalid_dpop_proof`), as `dpop_bound_access_tokens`. */
    public bool $requireDpop = false;

    /**
     * The nonce every proof must carry (RFC 9449 §8, §9), or null for none: a proof without it is answered
     * `use_dpop_nonce` with it in `DPoP-Nonce`.
     */
    public ?string $dpopNonce = null;

    /** The nonce userinfo asks for instead of {@see FakeProvider::$dpopNonce}, as a resource of its own (§9). */
    public ?string $resourceNonce = null;

    /** Whether each `use_dpop_nonce` answer gives a new nonce: a proof can then never carry the current one. */
    public bool $rotateNonce = false;

    /** The key thumbprint the next tokens are bound to instead of the proof's: another key's; null for the proof's. */
    public ?string $bindTo = null;

    /**
     * Every DPoP proof checked, where it was sent and what it said, refused ones included: `header` and `claims` as
     * sent, `refused` the reason, or null.
     *
     * @var list<array{url: string, header: array<array-key, mixed>, claims: array<array-key, mixed>, refused: ?string}>
     */
    public array $proofs = [];

    /** @var (Closure(RequestInterface): ResponseInterface)|null what answers at {@see FakeProvider::API}; else `200` */
    public ?Closure $api = null;

    /** @var array<string, true> the proofs' `jti`s seen, by key */
    private array $jtis = [];

    /** @var array<string, string> the key thumbprint each live access token is bound to */
    private array $bound = [];

    /** @var array<string, array<array-key, mixed>> */
    private array $pushed = [];

    /** @var array<string, array<array-key, mixed>> */
    private array $codes = [];

    /** @var array<string, string> live access tokens, and whose */
    private array $accessTokens = [];

    /** @var array<string, array{scope: string, family: string, spent: bool}> the refresh tokens it gave out */
    private array $refreshTokens = [];

    /** @var array<string, true> the refresh families revoked, as a replay revokes one */
    private array $revoked = [];

    private readonly Psr17Factory $factory;

    /**
     * @param array<string, mixed> $person
     */
    public function __construct(
        private readonly int $now,
        public bool $par = true,
        public bool $issParameter = true,
        public array $person = [
            'sub' => 'usr_fake',
            'name' => 'Ada Lovelace',
            'email' => 'ada@example.test',
            'email_verified' => true,
        ],
        public ?string $sid = 'sid_fake',
        private readonly ?ClockInterface $clock = null,
    ) {
        $this->factory = new Psr17Factory();
        $this->secrets[] = self::CLIENT_SECRET;
        $this->secrets[] = self::DESCRIPTION;
    }

    /** How many requests went to \$url. */
    public function sent(string $url): int
    {
        $sent = 0;
        foreach ($this->requests as $request) {
            if ($request['url'] === $url || str_starts_with($request['url'], $url . '?')) {
                ++$sent;
            }
        }

        return $sent;
    }

    /** @return list<array{method: string, url: string, headers: array<array-key, array<array-key, string>>, form: array<array-key, mixed>}> */
    public function requestsTo(string $url): array
    {
        return array_values(array_filter(
            $this->requests,
            static fn (array $request): bool => $request['url'] === $url,
        ));
    }

    /**
     * The browser at the authorization endpoint: the callback URL the provider sends it back to, with a code, the
     * `state` and (when it says so) `iss`. \$error answers with that error and a description instead; \$iss and
     * \$state replace what is sent back.
     */
    public function authorize(
        string $location,
        ?string $error = null,
        ?string $iss = null,
        ?string $state = null,
    ): string {
        if (!str_starts_with($location, self::AUTHORIZE . '?')) {
            throw new LogicException('The sign-in did not send the browser to the authorization endpoint.');
        }
        parse_str((string) parse_url($location, PHP_URL_QUERY), $parameters);
        /** @var mixed $requestUri */
        $requestUri = $parameters['request_uri'] ?? null;
        if (is_string($requestUri)) {
            $stored = $this->pushed[$requestUri] ?? null;
            unset($this->pushed[$requestUri]);
            if ($stored === null || ($parameters['client_id'] ?? null) !== self::CLIENT_ID) {
                throw new LogicException('The authorization request names a request_uri the provider did not issue.');
            }
            $parameters = $stored;
        }
        if (
            ($parameters['client_id'] ?? null) !== self::CLIENT_ID
            || ($parameters['response_type'] ?? null) !== 'code'
            || ($parameters['code_challenge_method'] ?? null) !== 'S256'
            || ($parameters['code_challenge'] ?? '') === ''
            || !isset($parameters['redirect_uri'])
        ) {
            throw new LogicException('The provider refuses the authorization request.');
        }
        $callback = [];
        $callback['state'] = $state ?? (string) ($parameters['state'] ?? '');
        if ($this->issParameter || $iss !== null) {
            $callback['iss'] = $iss ?? self::ISSUER;
        }
        if ($error !== null) {
            $callback['error'] = $error;
            $callback['error_description'] = self::DESCRIPTION;
        } else {
            $code = 'code_' . bin2hex(random_bytes(16));
            $this->secrets[] = $code;
            $this->codes[$code] = $parameters;
            $callback['code'] = $code;
        }

        return (string) $parameters['redirect_uri'] . '?' . http_build_query($callback, '', '&', PHP_QUERY_RFC3986);
    }

    /**
     * A logout token for the person and the session it signs in (Back-Channel Logout §2.4), as the issuer posts it
     * when that session ends: `typ` `logout+jwt`, the back-channel logout event, a fresh `jti`. \$claims and \$header
     * go over it (a null removes one); \$signedWith is who signs it, as for {@see FakeProvider::$idToken}.
     *
     * @param array<string, mixed> $claims
     * @param array<string, mixed> $header
     */
    public function logoutToken(array $claims = [], array $header = [], string $signedWith = 'issuer'): string
    {
        $claims += [
            'iss' => self::ISSUER,
            'aud' => self::CLIENT_ID,
            'iat' => $this->time(),
            'exp' => $this->time() + 120,
            'jti' => bin2hex(random_bytes(16)),
            'sub' => $this->person['sub'],
            'sid' => $this->sid,
            'events' => ['http://schemas.openid.net/event/backchannel-logout' => new stdClass()],
        ];
        $keys = Tokens::keys();
        [$key, $alg] = match ($signedWith) {
            'foreign' => [$keys->foreign, 'ES256'],
            'hmac' => [$keys->secretClient, 'HS256'],
            'pss' => [$keys->withoutAlg($keys->rsa), 'PS256'],
            'ec' => [$keys->ec, 'ES256'],
            'none' => [null, 'none'],
            default => [$keys->rsa, 'RS256'],
        };
        $header += [
            'alg' => $alg,
            'typ' => 'logout+jwt',
            'kid' => in_array($signedWith, ['ec', 'foreign', 'hmac', 'none'], true) ? 'ec' : 'rsa',
        ];
        $token = self::jwt(
            array_filter($header, static fn (mixed $value): bool => $value !== null),
            array_filter($claims, static fn (mixed $value): bool => $value !== null),
            $key,
            $alg,
        );
        $this->secrets[] = $token;

        return $token;
    }

    #[Override]
    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        $url = (string) $request->getUri();
        $form = [];
        if ($request->getMethod() === RequestMethodInterface::METHOD_POST) {
            parse_str((string) $request->getBody(), $form);
        }
        $this->requests[] = [
            'method' => $request->getMethod(),
            'url' => $url,
            'headers' => $request->getHeaders(),
            'form' => $form,
        ];
        if (in_array($url, $this->down, true)) {
            throw new class ('The network is down.') extends RuntimeException implements ClientExceptionInterface {
            };
        }
        if ($request->getUri()->getHost() === (string) parse_url(self::API, PHP_URL_HOST)) {
            return $this->api === null ? $this->json(['reports' => []]) : ($this->api)($request);
        }

        return match ($request->getMethod() . ' ' . $url) {
            'GET ' . self::DISCOVERY => $this->json($this->discoveryDocument(), StatusCodeInterface::STATUS_OK, [
                'Cache-Control' => 'public, max-age=300',
            ]),
            'GET ' . self::JWKS => $this->json($this->jwks ?? Tokens::keys()->jwks()),
            'POST ' . self::PAR => $this->pushedRequest($request, $form),
            'POST ' . self::TOKEN => $this->token($request, $form),
            'GET ' . self::USERINFO => $this->userinfoAnswer($request),
            'POST ' . self::REVOKE => $this->revocation($request, $form),
            default => $this->json(['error' => 'not_found'], StatusCodeInterface::STATUS_NOT_FOUND),
        };
    }

    /** @return array<string, mixed> */
    private function discoveryDocument(): array
    {
        $document = $this->discovery + [
            'issuer' => self::ISSUER,
            'authorization_endpoint' => self::AUTHORIZE,
            'token_endpoint' => self::TOKEN,
            'userinfo_endpoint' => self::USERINFO,
            'jwks_uri' => self::JWKS,
            'revocation_endpoint' => self::REVOKE,
            'end_session_endpoint' => self::END_SESSION,
            'authorization_response_iss_parameter_supported' => $this->issParameter,
            'response_types_supported' => ['code'],
            'subject_types_supported' => ['public'],
            'id_token_signing_alg_values_supported' => ['RS256', 'ES256'],
            'code_challenge_methods_supported' => ['S256'],
            'token_endpoint_auth_methods_supported' => ['client_secret_basic', 'client_secret_post'],
        ];
        if ($this->par && !isset($this->discovery['pushed_authorization_request_endpoint'])) {
            $document['pushed_authorization_request_endpoint'] = self::PAR;
        }

        return array_filter($document, static fn (mixed $value): bool => $value !== null);
    }

    /** @param array<array-key, mixed> $form */
    private function pushedRequest(RequestInterface $request, array $form): ResponseInterface
    {
        if (!$this->par) {
            return $this->oauthError('invalid_request', StatusCodeInterface::STATUS_NOT_FOUND);
        }
        if (!$this->authenticated($request, $form)) {
            return $this->oauthError('invalid_client', StatusCodeInterface::STATUS_UNAUTHORIZED);
        }
        $proof = $this->proofAt($request, self::PAR, null);
        if ($proof instanceof ResponseInterface) {
            return $proof;
        }
        unset($form['client_secret']);
        // The pushed request's proof binds the code to its key, as dpop_jkt would (RFC 9449 §10.1).
        if ($proof !== null) {
            $form['dpop_jkt'] = $proof;
        }
        $requestUri = 'urn:ietf:params:oauth:request_uri:' . bin2hex(random_bytes(16));
        $this->pushed[$requestUri] = $form;

        return $this->json(array_filter(
            $this->parAnswer + ['request_uri' => $requestUri, 'expires_in' => 60],
            static fn (mixed $value): bool => $value !== null,
        ), $this->parStatus);
    }

    /** @param array<array-key, mixed> $form */
    private function token(RequestInterface $request, array $form): ResponseInterface
    {
        if (!$this->authenticated($request, $form)) {
            return $this->oauthError('invalid_client', StatusCodeInterface::STATUS_UNAUTHORIZED);
        }
        $proof = $this->proofAt($request, self::TOKEN, null);
        if ($proof instanceof ResponseInterface) {
            return $proof;
        }
        if ($proof === null && $this->requireDpop) {
            return $this->oauthError('invalid_dpop_proof');
        }
        if ($this->tokenError !== null) {
            ['error' => $error, 'status' => $status] = $this->tokenError;
            $this->tokenError = null;

            return $this->oauthError($error, $status);
        }
        if (($form['grant_type'] ?? null) === 'refresh_token') {
            return $this->refresh((string) ($form['refresh_token'] ?? ''), $proof);
        }
        if (($form['grant_type'] ?? null) !== 'authorization_code') {
            return $this->oauthError('unsupported_grant_type');
        }
        $code = (string) ($form['code'] ?? '');
        $grant = $this->codes[$code] ?? null;
        unset($this->codes[$code]);
        if ($grant === null || ($form['redirect_uri'] ?? null) !== ($grant['redirect_uri'] ?? null)) {
            return $this->oauthError('invalid_grant');
        }
        $challenge = self::encode(hash('sha256', (string) ($form['code_verifier'] ?? ''), true));
        if ($challenge !== ($grant['code_challenge'] ?? null)) {
            return $this->oauthError('invalid_grant');
        }
        // A code bound to a key is redeemed with a proof by that key only (RFC 9449 §10).
        if (isset($grant['dpop_jkt']) && $grant['dpop_jkt'] !== $proof) {
            return $this->oauthError('invalid_dpop_proof');
        }

        $scope = (string) ($grant['scope'] ?? 'openid');
        $refreshToken = $this->newRefreshToken($scope, bin2hex(random_bytes(8)));

        return $this->tokens($scope, $refreshToken, $this->issueIdToken($grant), $proof);
    }

    /**
     * The refresh token grant (RFC 6749 §6), as Clavia runs it: a refresh token is spent on its use, and one
     * presented again revokes its whole family (RFC 9700 §4.14.2).
     */
    private function refresh(string $presented, ?string $jkt): ResponseInterface
    {
        ++$this->refreshes;
        if ($this->suspendRefresh && Fiber::getCurrent() !== null) {
            Fiber::suspend();
        }
        $known = $this->refreshTokens[$presented] ?? null;
        if ($known === null || isset($this->revoked[$known['family']])) {
            return $this->oauthError('invalid_grant');
        }
        if ($known['spent']) {
            $this->revoked[$known['family']] = true;

            return $this->oauthError('invalid_grant');
        }
        $refreshToken = null;
        if ($this->rotateRefreshTokens) {
            $this->refreshTokens[$presented]['spent'] = true;
            $refreshToken = $this->newRefreshToken($known['scope'], $known['family']);
        }

        return $this->tokens(
            $known['scope'],
            $refreshToken,
            $this->refreshIdToken ? $this->issueIdToken([]) : null,
            $jkt,
        );
    }

    /**
     * Token revocation (RFC 7009 §2): the client authenticated, the token's family revoked, and `200` with an empty
     * body and no content type, as §2.2 allows; or the status the test set, once.
     *
     * @param array<array-key, mixed> $form
     */
    private function revocation(RequestInterface $request, array $form): ResponseInterface
    {
        if ($this->onRevocation !== null) {
            ($this->onRevocation)();
        }
        if (!$this->authenticated($request, $form)) {
            return $this->oauthError('invalid_client', StatusCodeInterface::STATUS_UNAUTHORIZED);
        }
        $status = $this->revocationStatus;
        $this->revocationStatus = null;
        if ($status !== null) {
            return $this->oauthError('temporarily_unavailable', $status);
        }
        $token = (string) ($form['token'] ?? '');
        $this->revokedTokens[] = $token;
        $known = $this->refreshTokens[$token] ?? null;
        if ($known !== null) {
            $this->revoked[$known['family']] = true;
        }

        return $this->factory->createResponse(StatusCodeInterface::STATUS_OK);
    }

    private function newRefreshToken(string $scope, string $family): string
    {
        $refreshToken = 'rt_' . bin2hex(random_bytes(16));
        $this->refreshTokens[$refreshToken] = ['scope' => $scope, 'family' => $family, 'spent' => false];
        $this->secrets[] = $refreshToken;

        return $refreshToken;
    }

    /**
     * A token answer with a new access token, and what else is given, under the test's \$tokenAnswer. With \$jkt (the
     * request's proof's key), the access token is bound to it, or to {@see FakeProvider::$bindTo}: `token_type`
     * `DPoP` (RFC 9449 §5).
     */
    private function tokens(string $scope, ?string $refreshToken, ?string $idToken, ?string $jkt): ResponseInterface
    {
        $accessToken = 'at_' . bin2hex(random_bytes(16));
        $this->accessTokens[$accessToken] = (string) $this->person['sub'];
        if ($jkt !== null) {
            $this->bound[$accessToken] = $this->bindTo ?? $jkt;
        }
        $this->secrets[] = $accessToken;
        if ($idToken !== null) {
            $this->secrets[] = $idToken;
        }
        $answer = ($this->tokenAnswer ?? []) + [
            'access_token' => $accessToken,
            'token_type' => $jkt === null ? 'Bearer' : 'DPoP',
            'expires_in' => 300,
            'refresh_token' => $refreshToken,
            'scope' => $scope,
            'id_token' => $idToken,
        ];
        $this->tokenAnswer = null;

        return $this->json(
            array_filter($answer, static fn (mixed $value): bool => $value !== null),
            StatusCodeInterface::STATUS_OK,
            ['Cache-Control' => 'no-store'],
        );
    }

    private function userinfoAnswer(RequestInterface $request): ResponseInterface
    {
        $authorization = $request->getHeaderLine('Authorization');
        [$scheme, $token] = explode(' ', $authorization, 2) + [1 => ''];
        if (!isset($this->accessTokens[$token])) {
            return $this->json(['error' => 'invalid_token'], StatusCodeInterface::STATUS_UNAUTHORIZED, [
                'WWW-Authenticate' => 'Bearer error="invalid_token"',
            ]);
        }
        // A bound token is taken as DPoP only, with a proof by its key naming it (RFC 9449 §7.1); one that is not,
        // as Bearer only.
        $jkt = $this->bound[$token] ?? null;
        if ($jkt === null ? $scheme !== 'Bearer' : $scheme !== 'DPoP') {
            return $this->json(['error' => 'invalid_token'], StatusCodeInterface::STATUS_UNAUTHORIZED, [
                'WWW-Authenticate' => ($jkt === null ? 'Bearer' : 'DPoP') . ' error="invalid_token"',
            ]);
        }
        if ($jkt !== null) {
            $proof = $this->proofAt($request, self::USERINFO, $token);
            if ($proof instanceof ResponseInterface) {
                return $proof;
            }
            if ($proof !== $jkt) {
                return $this->json(['error' => 'invalid_dpop_proof'], StatusCodeInterface::STATUS_UNAUTHORIZED, [
                    'WWW-Authenticate' => 'DPoP error="invalid_dpop_proof"',
                ]);
            }
        }
        $answer = ($this->userinfo ?? []) + $this->person;
        $this->userinfo = null;

        return $this->json(array_filter($answer, static fn (mixed $value): bool => $value !== null));
    }

    /** @param array<array-key, mixed> $grant */
    private function issueIdToken(array $grant): string
    {
        $tampering = $this->idToken ?? [];
        $this->idToken = null;
        $claims = ($tampering['claims'] ?? []) + [
            'iss' => self::ISSUER,
            'sub' => $this->person['sub'],
            'aud' => self::CLIENT_ID,
            'iat' => $this->time(),
            'exp' => $this->time() + 300,
            'auth_time' => $this->now,
            'nonce' => $grant['nonce'] ?? null,
            'sid' => $this->sid,
        ];
        $signedWith = $tampering['signedWith'] ?? 'issuer';
        $keys = Tokens::keys();
        [$key, $alg] = match ($signedWith) {
            'foreign' => [$keys->foreign, 'ES256'],
            'hmac' => [$keys->secretClient, 'HS256'],
            'pss' => [$keys->withoutAlg($keys->rsa), 'PS256'],
            'ec' => [$keys->ec, 'ES256'],
            'none' => [null, 'none'],
            default => [$keys->rsa, 'RS256'],
        };
        $header = ($tampering['header'] ?? []) + [
            'alg' => $alg,
            'typ' => 'JWT',
            'kid' => in_array($signedWith, ['ec', 'foreign', 'hmac', 'none'], true) ? 'ec' : 'rsa',
        ];

        return self::jwt(
            array_filter($header, static fn (mixed $value): bool => $value !== null),
            array_filter($claims, static fn (mixed $value): bool => $value !== null),
            $key,
            $alg,
        );
    }

    /**
     * Checks a DPoP proof as a server does (RFC 9449 §4.3): one compact JWS, `typ` `dpop+jwt`, ES256 with a public
     * P-256 key in `jwk` and no private member, signed by that key; `htm` \$method and `htu` \$url exactly; `iat`
     * within a minute of \$now; `ath` the hash of \$accessToken when one goes with it, and none otherwise; a `jti`
     * not in \$seen, which then is. The key's RFC 7638 thumbprint, with the proof's header and claims; or why it is
     * refused.
     *
     * @param array<string, true> $seen
     * @return array{jkt?: string, refused?: string, header: array<array-key, mixed>, claims: array<array-key, mixed>}
     */
    public static function checkProof(
        string $proof,
        string $method,
        string $url,
        int $now,
        ?string $accessToken,
        array &$seen,
    ): array {
        $parts = explode('.', $proof);
        /** @var mixed $header */
        $header = json_decode(base64_decode(strtr($parts[0], '-_', '+/')), true);
        /** @var mixed $claims */
        $claims = json_decode(base64_decode(strtr($parts[1] ?? '', '-_', '+/')), true);
        $header = is_array($header) ? $header : [];
        $claims = is_array($claims) ? $claims : [];
        $refused = static fn (string $why): array => ['refused' => $why, 'header' => $header, 'claims' => $claims];
        /** @var mixed $jwk */
        $jwk = $header['jwk'] ?? null;
        if (
            count($parts) !== 3
            || ($header['typ'] ?? null) !== 'dpop+jwt'
            || ($header['alg'] ?? null) !== 'ES256'
            || !is_array($jwk)
            || ($jwk['kty'] ?? null) !== 'EC'
            || ($jwk['crv'] ?? null) !== 'P-256'
            || isset($jwk['d'])
        ) {
            return $refused('header');
        }
        /** @var array<string, mixed> $jwk */
        $key = new JWK($jwk);
        try {
            $jws = (new CompactSerializer())->unserialize($proof);
            $signed = (new JWSVerifier(new AlgorithmManager([new ES256()])))->verifyWithKey($jws, $key, 0);
        } catch (Throwable) {
            $signed = false;
        }
        if (!$signed) {
            return $refused('signature');
        }
        $jti = $claims['jti'] ?? null;
        $iat = $claims['iat'] ?? null;
        if (($claims['htm'] ?? null) !== $method || ($claims['htu'] ?? null) !== $url) {
            return $refused('htm or htu');
        }
        if (!is_int($iat) || abs($now - $iat) > 60) {
            return $refused('iat');
        }
        $ath = $accessToken === null ? null : self::encode(hash('sha256', $accessToken, true));
        if (($claims['ath'] ?? null) !== $ath || ($accessToken === null && array_key_exists('ath', $claims))) {
            return $refused('ath');
        }
        $jkt = $key->thumbprint('sha256');
        if (!is_string($jti) || $jti === '' || isset($seen[$jkt . ' ' . $jti])) {
            return $refused('jti');
        }
        $seen[$jkt . ' ' . $jti] = true;

        return ['jkt' => $jkt, 'header' => $header, 'claims' => $claims];
    }

    /**
     * The thumbprint of the key of the request's DPoP proof, null when it has none, or the refusal to answer with:
     * a proof refused, or one without the nonce the test set (`use_dpop_nonce`, with the nonce). An authorization
     * server answers `400` with an OAuth 2.0 error (RFC 9449 §8); a resource, userinfo, `401` with a challenge (§9).
     */
    private function proofAt(
        RequestInterface $request,
        string $url,
        ?string $accessToken,
    ): string|ResponseInterface|null {
        $headers = $request->getHeader('DPoP');
        if ($headers === []) {
            return null;
        }
        $resource = $url === self::USERINFO;
        $this->secrets[] = $headers[0];
        $checked = count($headers) === 1
            ? self::checkProof($headers[0], $request->getMethod(), $url, $this->time(), $accessToken, $this->jtis)
            : ['refused' => 'headers', 'header' => [], 'claims' => []];
        $refused = $checked['refused'] ?? null;
        /** @var mixed $nonce */
        $nonce = $checked['claims']['nonce'] ?? null;
        $required = $resource ? ($this->resourceNonce ?? $this->dpopNonce) : $this->dpopNonce;
        if ($refused === null && $required !== null && $nonce !== $required) {
            $refused = 'nonce';
        }
        $this->proofs[] = [
            'url' => $url,
            'header' => $checked['header'],
            'claims' => $checked['claims'],
            'refused' => $refused,
        ];
        if ($refused === 'nonce') {
            $nonce = (string) $required;
            // The nonce given is spent at once: the proof that carries it is refused too.
            if ($this->rotateNonce) {
                $this->dpopNonce = 'nonce-' . bin2hex(random_bytes(4));
            }

            return $resource
                ? $this->json(['error' => 'use_dpop_nonce'], StatusCodeInterface::STATUS_UNAUTHORIZED, [
                    'WWW-Authenticate' => 'DPoP error="use_dpop_nonce"',
                    'DPoP-Nonce' => $nonce,
                ])
                : $this->json(
                    ['error' => 'use_dpop_nonce', 'error_description' => self::DESCRIPTION],
                    StatusCodeInterface::STATUS_BAD_REQUEST,
                    ['DPoP-Nonce' => $nonce],
                );
        }
        if ($refused !== null) {
            return $resource
                ? $this->json(['error' => 'invalid_dpop_proof'], StatusCodeInterface::STATUS_UNAUTHORIZED, [
                    'WWW-Authenticate' => 'DPoP error="invalid_dpop_proof"',
                ])
                : $this->oauthError('invalid_dpop_proof');
        }

        return $checked['jkt'] ?? null;
    }

    private function time(): int
    {
        return $this->clock?->now()->getTimestamp() ?? $this->now;
    }

    /** @param array<array-key, mixed> $form */
    private function authenticated(RequestInterface $request, array $form): bool
    {
        $basic = $request->getHeaderLine('Authorization');
        if (str_starts_with($basic, 'Basic ')) {
            $decoded = (string) base64_decode(substr($basic, 6), true);
            if (!str_contains($decoded, ':')) {
                return false;
            }
            $parts = explode(':', $decoded, 2);
            $id = $parts[0];
            $secret = $parts[1] ?? '';

            return urldecode($id) === self::CLIENT_ID && urldecode($secret) === self::CLIENT_SECRET;
        }

        return ($form['client_id'] ?? null) === self::CLIENT_ID
            && ($form['client_secret'] ?? null) === self::CLIENT_SECRET;
    }

    /**
     * @param array<string, mixed> $header
     * @param array<string, mixed> $claims
     */
    private static function jwt(array $header, array $claims, ?JWK $key, string $alg): string
    {
        $payload = json_encode($claims, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        if ($key === null) {
            return self::encode(json_encode($header, JSON_THROW_ON_ERROR)) . '.' . self::encode($payload) . '.';
        }
        $algorithm = match ($alg) {
            'HS256' => new HS256(),
            'PS256' => new PS256(),
            'RS256' => new RS256(),
            default => new ES256(),
        };
        $jws = (new JWSBuilder(new AlgorithmManager([$algorithm])))
            ->withPayload($payload)
            ->addSignature($key, $header)
            ->build();

        return (new CompactSerializer())->serialize($jws, 0);
    }

    private static function encode(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }

    /** @param array<string, string> $headers */
    private function json(
        array $body,
        int $status = StatusCodeInterface::STATUS_OK,
        array $headers = [],
    ): ResponseInterface {
        $response = $this->factory->createResponse($status)
            ->withHeader('Content-Type', 'application/json')
            ->withBody($this->factory->createStream(json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES)));
        foreach ($headers as $name => $value) {
            $response = $response->withHeader($name, $value);
        }

        return $response;
    }

    private function oauthError(string $error, int $status = StatusCodeInterface::STATUS_BAD_REQUEST): ResponseInterface
    {
        return $this->json(['error' => $error, 'error_description' => self::DESCRIPTION], $status);
    }
}
