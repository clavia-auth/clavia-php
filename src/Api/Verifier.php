<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Api;

use Clavia\Sdk\ClientAuthentication;
use Clavia\Sdk\Discovery;
use Clavia\Sdk\Internal\DpopProof;
use Clavia\Sdk\Internal\Jws;
use Clavia\Sdk\Internal\Url;
use Clavia\Sdk\IssuerProblem;
use Clavia\Sdk\IssuerUnavailable;
use Clavia\Sdk\ReplayCache;
use InvalidArgumentException;
use Psr\Http\Message\ServerRequestInterface;
use RuntimeException;
use Throwable;

use function array_diff;
use function base64_encode;
use function count;
use function hash;
use function in_array;
use function is_array;
use function is_int;
use function is_string;
use function min;
use function parse_url;
use function preg_match;
use function rtrim;
use function str_contains;
use function strtolower;
use function substr_count;
use function trim;
use function urlencode;

use const PHP_URL_PATH;
use const PHP_URL_QUERY;

/**
 * Checks the access tokens an API is sent (clavia's `docs/design/sdks.md` §2 _Token checks (API)_ and §5.6), as
 * `@clavia-auth/core/api` does:
 *
 * - Credentials come from the `Authorization` header only (RFC 6750 §2.1): never the query, never the body. `Bearer`,
 *   or `DPoP` with exactly one `DPoP` proof header (RFC 9449 §7). No header, or another scheme, is a bare challenge
 *   naming both.
 * - A JWT (RFC 9068) is verified here: `typ` `at+jwt`; the issuer's key by `kid`, with the key's own algorithm,
 *   never the header's (`none` never passes); `iss` exactly the issuer; `aud` this API's audience; `exp` (and `nbf`)
 *   with the leeway, 30 seconds by default, 0 to 120.
 * - Any other token, or every token with {@see Introspection::forEveryToken()}, is asked of the introspection
 *   endpoint (RFC 7662): it must be `active`, then holds to the same `iss`, `aud` and `exp` checks.
 * - The audience is checked before any scope. Then the route's scopes (`403 insufficient_scope`), then its level
 *   and how recent the sign-in is (`401 insufficient_user_authentication`, RFC 9470 §3).
 * - A token bound to a key (`cnf.jkt`) needs the `DPoP` scheme and a proof that holds, checked as Clavia checks its
 *   own (the API's configured URL as `htu`, never `Host`; `ath`; the key's thumbprint; its `jti` once, in the
 *   {@see ReplayCache}). Bound, it is refused as `Bearer`; unbound, it is refused as `DPoP` (RFC 9449 §7.2).
 *
 * Every refusal is a {@see TokenRefused} that renders its own response. No token is logged.
 *
 * Example:
 *
 * ```php
 * $verifier = new Verifier(
 *     $discovery,
 *     audience: 'https://reports.example.com',
 *     url: 'https://reports.example.com',
 *     replayCache: new RedisReplayCache($redis),
 *     introspection: Introspection::asClient('reports-api', $secret),
 * );
 * $token = $verifier->verify($request, Requirements::scopes('read:reports'));
 * ```
 */
final class Verifier
{
    public const int DEFAULT_LEEWAY = 30;
    public const int MOST_LEEWAY = 120;

    /** A scheme, then RFC 6750 §2.1's `b64token`. */
    private const string CREDENTIALS = '/^(Bearer|DPoP) +([A-Za-z0-9\-._~+\/]+=*) *$/iD';

    private const string INTROSPECTION = 'introspection_endpoint';

    /**
     * The `token_type` an introspection answer may give an access token: its scheme (RFC 6750, RFC 9449), or its
     * type's name (RFC 8693 §3). Anything else (a refresh token, an ID token) is not one, whatever else it says.
     */
    private const array ACCESS_TOKEN_TYPES = [
        'bearer',
        'dpop',
        'access_token',
        'urn:ietf:params:oauth:token-type:access_token',
    ];

    /** What may be quoted in a challenge (RFC 9110 §5.6.4): printable ASCII but a space, a quote or a backslash. */
    private const string QUOTABLE = '/^[\x21\x23-\x5B\x5D-\x7E]+$/D';

    private readonly string $resource;

    private readonly string $metadataUrl;

    /** The API's origin, from its configured URL: what a DPoP proof's `htu` names, with the request's path. */
    private readonly string $origin;

    /**
     * @param string $audience the API's identifier at the issuer: a token whose `aud` does not name it is refused
     * @param string $url the API's public URL, as its callers reach it: where its metadata is (RFC 9728), and the
     *        origin a DPoP proof's `htu` must name, whatever the request's `Host` says
     * @param ReplayCache $replayCache where DPoP proofs are claimed, each once: shared by every process of the API
     * @param int $leeway seconds of clock difference accepted on `exp` and `nbf`
     * @throws InvalidArgumentException when the audience is empty, the URL is not one the issuer's environment
     *         allows (https, or http to this machine in development) or carries a query, or the leeway is not
     *         between 0 and 120
     */
    public function __construct(
        private readonly Discovery $discovery,
        private readonly string $audience,
        string $url,
        private readonly ReplayCache $replayCache,
        private readonly ?Introspection $introspection = null,
        private readonly int $leeway = self::DEFAULT_LEEWAY,
    ) {
        if ($audience === '') {
            throw new InvalidArgumentException('The audience is required.');
        }
        if (
            !$discovery->issuer()->permits($url)
            || parse_url($url, PHP_URL_QUERY) !== null
            || preg_match(self::QUOTABLE, $url) !== 1
        ) {
            throw new InvalidArgumentException(
                'The API\'s URL must be https (plain http only to localhost, in development), with no query, '
                . 'fragment or credentials.',
            );
        }
        if ($leeway < 0 || $leeway > self::MOST_LEEWAY) {
            throw new InvalidArgumentException('The leeway is a number of seconds, from 0 to 120.');
        }
        $this->origin = (string) self::origin($url);
        $this->resource = self::resourceIdentifier($audience, $url);
        $this->metadataUrl = self::wellKnown($this->resource);
    }

    /**
     * The token \$request carries, checked for this API and for what the route requires.
     *
     * @throws TokenRefused
     */
    public function verify(ServerRequestInterface $request, ?Requirements $requirements = null): AccessToken
    {
        $requirements ??= Requirements::none();
        [$dpop, $token] = $this->credentials($request);
        $scheme = $dpop ? ChallengeScheme::DPoP : ChallengeScheme::Bearer;

        try {
            $jwt = substr_count($token, '.') === 2;
            $introspection = $this->introspection;
            if ($introspection !== null && ($introspection->always || !$jwt)) {
                $checked = $this->introspect($token, $introspection);
            } else {
                $checked = $jwt ? $this->verifyJwt($token) : null;
            }
        } catch (IssuerUnavailable $error) {
            throw $this->refused(TokenRefusal::Unavailable, $scheme, previous: $error);
        }
        if ($checked === null) {
            throw $this->refused(TokenRefusal::InvalidToken, $scheme);
        }

        // The binding (RFC 9449 §7.2): a bound token needs its proof, and an unbound one is never sent as DPoP.
        // Either way the client is told to use DPoP.
        if ($dpop !== ($checked->jkt !== null)) {
            throw $this->refused(TokenRefusal::InvalidToken, ChallengeScheme::DPoP);
        }
        if ($checked->jkt !== null && !$this->proofHolds($request, $token, $checked->jkt)) {
            throw $this->refused(TokenRefusal::InvalidDpopProof, ChallengeScheme::DPoP);
        }

        if (array_diff($requirements->scopes, $checked->scopes) !== []) {
            throw $this->refused(TokenRefusal::InsufficientScope, $scheme, $requirements->scopes);
        }
        $acrFallsShort = $requirements->acr !== []
            && ($checked->acr === null || !in_array($checked->acr, $requirements->acr, true));
        $tooOld = $requirements->maxAge !== null
            && ($checked->authTime === null
                || $checked->authTime + $requirements->maxAge < $this->discovery->http()->now());
        // A level and a recent sign-in concern a person: a client acting as itself has none to step up.
        if (!$checked->machine && ($acrFallsShort || $tooOld)) {
            throw $this->refused(
                TokenRefusal::InsufficientUserAuthentication,
                $scheme,
                acrValues: $requirements->acr,
                maxAge: $requirements->maxAge,
            );
        }

        return $checked;
    }

    /**
     * The resource's identifier (RFC 9728 §2): the audience when it is a URL on the API's origin, its URL otherwise.
     */
    public function resource(): string
    {
        return $this->resource;
    }

    /** Where the API's metadata is: `/.well-known/oauth-protected-resource` before the resource's path (§3.1). */
    public function metadataUrl(): string
    {
        return $this->metadataUrl;
    }

    /** The issuer whose tokens this API accepts. */
    public function issuer(): string
    {
        return $this->discovery->issuer()->url;
    }

    /**
     * The scheme (DPoP or not) and the token in the `Authorization` header (RFC 6750 §2.1), the only place one is
     * read.
     *
     * @return array{bool, string}
     */
    private function credentials(ServerRequestInterface $request): array
    {
        $values = $request->getHeader('Authorization');
        if ($values === []) {
            throw $this->refused(TokenRefusal::Missing, ChallengeScheme::Both);
        }
        if (count($values) === 1 && preg_match(self::CREDENTIALS, $values[0], $match) === 1) {
            return [strtolower($match[1]) === 'dpop', $match[2]];
        }
        if (count($values) === 1 && preg_match('/^(bearer|dpop)(?: |$)/', strtolower($values[0]), $scheme) === 1) {
            // A scheme the API reads, with a token it cannot: a bad request, challenged in that scheme.
            throw $this->refused(
                TokenRefusal::InvalidRequest,
                $scheme[1] === 'dpop' ? ChallengeScheme::DPoP : ChallengeScheme::Bearer,
            );
        }
        // Another scheme is no credentials the API reads: a bare challenge. More than one header is a bad request.
        throw $this->refused(
            count($values) === 1 ? TokenRefusal::Missing : TokenRefusal::InvalidRequest,
            ChallengeScheme::Both,
        );
    }

    /**
     * Whether the request's one `DPoP` header holds a proof for this request, by the key the token is bound to.
     * The URL it must name is the API's configured origin and the request's path, never the request's `Host`.
     */
    private function proofHolds(ServerRequestInterface $request, string $token, string $jkt): bool
    {
        $proofs = $request->getHeader('DPoP');
        if (count($proofs) !== 1 || $proofs[0] === '' || str_contains($proofs[0], ',')) {
            return false;
        }
        try {
            return DpopProof::holds(
                trim($proofs[0]),
                $request->getMethod(),
                $this->origin . Url::path($request->getUri()->getPath()),
                $token,
                $jkt,
                $this->discovery->http()->now(),
                $this->replayCache,
            );
        } catch (RuntimeException $error) {
            // The replay cache cannot say whether the proof is new: refused, never let through.
            throw $this->refused(TokenRefusal::Unavailable, ChallengeScheme::DPoP, previous: $error);
        }
    }

    /**
     * @param list<string> $scopes
     * @param list<string> $acrValues
     */
    private function refused(
        TokenRefusal $reason,
        ChallengeScheme $scheme,
        array $scopes = [],
        array $acrValues = [],
        ?int $maxAge = null,
        ?Throwable $previous = null,
    ): TokenRefused {
        return new TokenRefused(
            $reason,
            $scheme,
            $this->metadataUrl,
            $scopes,
            $acrValues,
            $maxAge,
            DpopProof::ALGORITHMS,
            $previous,
        );
    }

    /** @throws IssuerUnavailable */
    private function verifyJwt(string $token): ?AccessToken
    {
        $verified = Jws::verified($token, $this->discovery->keys(), ['at+jwt']);
        if ($verified === null) {
            return null;
        }
        [, $claims] = $verified;
        /** @var mixed $exp */
        $exp = $claims['exp'] ?? null;
        if (
            ($claims['iss'] ?? null) !== $this->discovery->issuer()->url
            || !$this->forThisApi($claims['aud'] ?? null)
            || !is_int($exp)
            || !$this->current($exp, $claims['nbf'] ?? null)
            || !is_string($claims['sub'] ?? null)
            || !is_string($claims['client_id'] ?? null)
        ) {
            return null;
        }

        return AccessToken::fromClaims($claims, CheckedBy::Jwt);
    }

    /** @throws IssuerUnavailable */
    private function introspect(string $token, Introspection $introspection): ?AccessToken
    {
        $http = $this->discovery->http();
        $now = $http->now();
        // The cache may be shared by every API on this issuer: an answer is kept for this audience and this client
        // only, and is checked again when it is read, as it was when it came.
        $cacheKey = 'introspection.'
            . hash('sha256', $this->audience . "\0" . $introspection->clientId . "\0" . $token);
        if ($introspection->cacheFor > 0) {
            /** @var mixed $kept */
            $kept = $http->cached($cacheKey);
            if (is_array($kept) && is_int($kept['until'] ?? null) && $now < $kept['until']) {
                /** @var mixed $claims */
                $claims = $kept['claims'] ?? null;
                if (is_array($claims)) {
                    /** @var array<string, mixed> $claims */
                    return $this->holds($claims) ? AccessToken::fromClaims($claims, CheckedBy::Introspection) : null;
                }
            }
        }

        $endpoint = $this->discovery->document()->endpoint(self::INTROSPECTION);
        if ($endpoint === null) {
            throw $http->failed(new IssuerUnavailable(self::INTROSPECTION, IssuerProblem::Malformed));
        }
        $form = ['token' => $token, 'token_type_hint' => 'access_token'];
        $headers = [];
        if ($introspection->authentication === ClientAuthentication::ClientSecretPost) {
            $form += ['client_id' => $introspection->clientId, 'client_secret' => $introspection->secret()];
        } else {
            // RFC 6749 §2.3.1: each part form-encoded before it is joined and encoded in base64.
            $headers['Authorization'] = 'Basic '
                . base64_encode(urlencode($introspection->clientId) . ':' . urlencode($introspection->secret()));
        }
        [$answer] = $http->postForm(self::INTROSPECTION, $endpoint, $form, $headers);

        if (!$this->holds($answer)) {
            return null;
        }
        /** @var int|null $exp an integer when present: holds() said so */
        $exp = $answer['exp'] ?? null;
        if ($introspection->cacheFor > 0) {
            $until = is_int($exp) ? min($now + $introspection->cacheFor, $exp) : $now + $introspection->cacheFor;
            if ($until > $now) {
                $http->cache($cacheKey, ['until' => $until, 'claims' => $answer], $until - $now);
            }
        }

        return AccessToken::fromClaims($answer, CheckedBy::Introspection);
    }

    /**
     * Whether an introspection answer (RFC 7662 §2.2) is an active access token of this issuer for this API: `active`,
     * `iss` exact when given, `aud` naming this API, `exp` and `nbf` current when given, and a `token_type`, when
     * given, of an access token. `sub`, `client_id` and `exp` are optional there, so they are not required here.
     *
     * @param array<string, mixed> $answer
     */
    private function holds(array $answer): bool
    {
        /** @var mixed $exp */
        $exp = $answer['exp'] ?? null;
        /** @var mixed $type */
        $type = $answer['token_type'] ?? null;

        return ($answer['active'] ?? null) === true
            && (!isset($answer['iss']) || $answer['iss'] === $this->discovery->issuer()->url)
            && $this->forThisApi($answer['aud'] ?? null)
            && ($exp === null || (is_int($exp) && $this->current($exp, $answer['nbf'] ?? null)))
            && ($type === null || (is_string($type) && in_array(strtolower($type), self::ACCESS_TOKEN_TYPES, true)));
    }

    /** Whether `aud`, a string or a list of them, names this API (RFC 7519 §4.1.3). */
    private function forThisApi(mixed $aud): bool
    {
        return $aud === $this->audience || (is_array($aud) && in_array($this->audience, $aud, true));
    }

    /** Whether a token expiring at \$exp, and valid from \$nbf when given, is valid now, with the leeway. */
    private function current(int $exp, mixed $nbf): bool
    {
        $now = $this->discovery->http()->now();
        if ($now >= $exp + $this->leeway) {
            return false;
        }

        return $nbf === null || (is_int($nbf) && $nbf - $this->leeway <= $now);
    }

    /**
     * The audience when it is a URL on the API's own origin, with no query or fragment, as Clavia's API identifiers
     * usually are; the API's URL otherwise. Either is quoted in every challenge, so neither holds a quote.
     */
    private static function resourceIdentifier(string $audience, string $url): string
    {
        $parts = parse_url($audience);
        if (
            is_array($parts)
            && !isset($parts['query'])
            && !isset($parts['fragment'])
            && preg_match(self::QUOTABLE, $audience) === 1
            && self::origin($audience) !== null
            && self::origin($audience) === self::origin($url)
        ) {
            return $audience;
        }

        return $url;
    }

    /** `/.well-known/oauth-protected-resource` between the resource's origin and its path (RFC 9728 §3.1). */
    private static function wellKnown(string $resource): string
    {
        $path = rtrim((string) parse_url($resource, PHP_URL_PATH), '/');

        return (self::origin($resource) ?? '') . '/.well-known/oauth-protected-resource' . $path;
    }

    /** `scheme://host[:port]`, lower case, without a default port; null for anything but an http(s) URL. */
    private static function origin(string $url): ?string
    {
        $parts = parse_url($url);
        if (!is_array($parts) || !isset($parts['scheme'], $parts['host'])) {
            return null;
        }
        $scheme = strtolower($parts['scheme']);
        if ($scheme !== 'https' && $scheme !== 'http') {
            return null;
        }
        $port = $parts['port'] ?? null;
        $default = $scheme === 'https' ? 443 : 80;

        return $scheme . '://' . strtolower($parts['host']) . ($port === null || $port === $default ? '' : ':' . $port);
    }
}
