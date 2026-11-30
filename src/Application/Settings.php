<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Application;

use Clavia\Sdk\ClientAuthentication;
use Clavia\Sdk\Environment;
use Clavia\Sdk\Internal\Jws;
use Clavia\Sdk\Issuer;
use InvalidArgumentException;
use SensitiveParameter;

use function array_unique;
use function array_values;
use function getenv;
use function implode;
use function in_array;
use function is_array;
use function is_string;
use function min;
use function parse_url;
use function preg_match;
use function rtrim;
use function sprintf;
use function str_contains;
use function strtolower;

use const PHP_URL_SCHEME;

/**
 * What {@see Authentication} is configured with (clavia's `docs/design/sdks.md` §3), each value checked here: a
 * mistake is an `InvalidArgumentException` at start, not a failed sign-in later.
 *
 * - `issuer`: the {@see Issuer}, the single source of every endpoint.
 * - `clientId` and `clientSecret`, with the {@see ClientAuthentication} the client is registered with
 *   (`client_secret_basic` by default, or `client_secret_post`). The secret is never shown.
 * - `appUrl`: the application's public origin, with no path or query, and no default port (`:443`, `:80`): a browser
 *   leaves it out of `Origin`, which a sign-out compares with this URL. https; plain http only to this machine, with an
 *   issuer in {@see Environment::Development}. Over plain http the cookies lose their `__Host-` prefix and `Secure`
 *   (§2, _Cookies_).
 * - `sessionKeys`: the {@see SessionKeys} sessions and attempts are sealed with.
 * - `scopes`: `openid profile email` by default; `openid` is always asked for.
 * - `audience`: the one API the session's access token is for, if any.
 * - `absoluteLifetime`: how long a session lasts at most, 7 days by default, 5 minutes to 90 days.
 * - `idleLifetime`: how long it lasts unused, 1 day by default, 1 minute to `absoluteLifetime`. Left at its default,
 *   it is never longer than `absoluteLifetime`: a session of an hour is one of an hour unused too.
 * - `base`: where {@see Routes} serves its paths, `/auth` by default (`/auth/sign-in`, `/auth/callback`,
 *   `/auth/sign-out`).
 * - `signedOutPath`: where the browser lands once signed out, `/` by default: `appUrl` + this path is the
 *   `post_logout_redirect_uri` sent to the issuer, to be registered as one of the client's post-logout redirect URIs
 *   (OpenID Connect RP-Initiated Logout 1.0 §3).
 * - `dpop`: DPoP (RFC 9449), off by default. On ({@see Settings::withDpop()}), every session gets an ES256 key of its
 *   own ({@see DpopKey}), made at sign-in and sealed with it; the pushed request, the token requests and userinfo
 *   carry proofs by it, and {@see Authentication::send()} sends its access token as `DPoP`. For a client registered
 *   with `dpop_bound_access_tokens`, whose token requests the issuer refuses without a proof (`invalid_dpop_proof`).
 *
 * {@see Settings::fromEnvironment()} reads `CLAVIA_ISSUER`, `CLAVIA_CLIENT_ID`, `CLAVIA_CLIENT_SECRET`,
 * `CLAVIA_APP_URL` and `CLAVIA_SESSION_KEY`; nothing else reads the environment.
 *
 * Example:
 *
 * ```php
 * $settings = Settings::fromEnvironment()
 *     ->withAudience('https://reports.example.com')
 *     ->withAbsoluteLifetime(86_400)
 *     ->withIdleLifetime(2 * 3_600)
 *     ->withSignedOutPath('/goodbye')
 *     ->withDpop();
 *
 * $settings = Settings::of(
 *     Issuer::fromUrl('https://auth.example.com'),
 *     'reports-app',
 *     $secret,
 *     'https://reports.example.com',
 *     SessionKeys::fromKeys([$key]),
 * );
 * ```
 */
final readonly class Settings
{
    public const string CLIENT_ID = 'CLAVIA_CLIENT_ID';
    public const string CLIENT_SECRET = 'CLAVIA_CLIENT_SECRET';
    public const string APP_URL = 'CLAVIA_APP_URL';

    /** What is asked for when the application says nothing. */
    public const array DEFAULT_SCOPES = ['openid', 'profile', 'email'];

    public const int DEFAULT_ABSOLUTE_LIFETIME = 7 * 86_400;
    public const int LEAST_ABSOLUTE_LIFETIME = 300;
    public const int MOST_ABSOLUTE_LIFETIME = 90 * 86_400;

    public const int DEFAULT_IDLE_LIFETIME = 86_400;
    public const int LEAST_IDLE_LIFETIME = 60;

    public const string DEFAULT_BASE = '/auth';

    public const string DEFAULT_SIGNED_OUT_PATH = '/';

    /**
     * The algorithm the client's ID tokens are signed with unless it is registered otherwise: OpenID Connect Dynamic
     * Client Registration's default for `id_token_signed_response_alg` (§2), and what Clavia signs with.
     */
    public const string DEFAULT_ID_TOKEN_SIGNING_ALGORITHM = 'RS256';

    /** An OAuth 2.0 scope token (RFC 6749 §3.3). */
    private const string SCOPE = '/^[\x21\x23-\x5B\x5D-\x7E]+$/D';

    /** How long a session lasts unused, in seconds: never longer than {@see Settings::$absoluteLifetime}. */
    public int $idleLifetime;

    /**
     * @param list<string> $scopes
     * @param int|null $idle the idle lifetime the application set; null for the default
     */
    private function __construct(
        public Issuer $issuer,
        public string $clientId,
        private string $clientSecret,
        public ClientAuthentication $clientAuthentication,
        public string $appUrl,
        public SessionKeys $sessionKeys,
        public array $scopes,
        public ?string $audience,
        public int $absoluteLifetime,
        public string $base,
        private ?int $idle,
        public string $signedOutPath,
        public bool $dpop,
        public string $idTokenSigningAlgorithm,
    ) {
        $this->idleLifetime = $idle ?? min(self::DEFAULT_IDLE_LIFETIME, $absoluteLifetime);
    }

    /**
     * @throws InvalidArgumentException when the client id or secret is empty, or \$appUrl is not the application's
     *         https origin (plain http only to this machine, in development)
     */
    public static function of(
        Issuer $issuer,
        string $clientId,
        #[SensitiveParameter] string $clientSecret,
        string $appUrl,
        SessionKeys $sessionKeys,
        ClientAuthentication $clientAuthentication = ClientAuthentication::ClientSecretBasic,
    ): self {
        if ($clientId === '') {
            throw new InvalidArgumentException('The client id is required.');
        }
        if ($clientSecret === '') {
            throw new InvalidArgumentException('The client secret is required.');
        }

        return new self(
            $issuer,
            $clientId,
            $clientSecret,
            $clientAuthentication,
            self::origin($issuer, $appUrl),
            $sessionKeys,
            self::DEFAULT_SCOPES,
            null,
            self::DEFAULT_ABSOLUTE_LIFETIME,
            self::DEFAULT_BASE,
            null,
            self::DEFAULT_SIGNED_OUT_PATH,
            false,
            self::DEFAULT_ID_TOKEN_SIGNING_ALGORITHM,
        );
    }

    /**
     * The settings named by `CLAVIA_ISSUER`, `CLAVIA_CLIENT_ID`, `CLAVIA_CLIENT_SECRET`, `CLAVIA_APP_URL` and
     * `CLAVIA_SESSION_KEY`, from \$variables when given (for tests), from the process's environment otherwise; the
     * other settings at their defaults, for the `with` methods to change.
     *
     * @param array<string, string>|null $variables
     * @throws InvalidArgumentException when a variable is missing, empty or refused
     */
    public static function fromEnvironment(
        Environment $environment = Environment::Production,
        #[SensitiveParameter] ?array $variables = null,
        ClientAuthentication $clientAuthentication = ClientAuthentication::ClientSecretBasic,
    ): self {
        return self::of(
            Issuer::fromEnvironment($environment, $variables),
            self::variable(self::CLIENT_ID, $variables),
            self::variable(self::CLIENT_SECRET, $variables),
            self::variable(self::APP_URL, $variables),
            SessionKeys::fromEnvironment($variables),
            $clientAuthentication,
        );
    }

    /**
     * The scopes to ask for, `openid` first and always.
     *
     * @param list<string> $scopes
     * @throws InvalidArgumentException when one is not a scope token (RFC 6749 §3.3)
     */
    public function withScopes(array $scopes): self
    {
        foreach ($scopes as $scope) {
            if (preg_match(self::SCOPE, $scope) !== 1) {
                throw new InvalidArgumentException(
                    'Scopes are OAuth 2.0 scope tokens (RFC 6749 §3.3), with no space or quote.',
                );
            }
        }
        $scopes = array_values(array_unique(['openid', ...$scopes]));

        return $this->with(scopes: $scopes);
    }

    /** @throws InvalidArgumentException when \$audience is empty */
    public function withAudience(string $audience): self
    {
        if ($audience === '') {
            throw new InvalidArgumentException('The audience, when given, is the API\'s identifier.');
        }

        return $this->with(audience: $audience);
    }

    /**
     * @throws InvalidArgumentException when \$seconds is not from 5 minutes to 90 days, or is shorter than the idle
     *         lifetime set
     */
    public function withAbsoluteLifetime(int $seconds): self
    {
        if ($seconds < self::LEAST_ABSOLUTE_LIFETIME || $seconds > self::MOST_ABSOLUTE_LIFETIME) {
            throw new InvalidArgumentException(sprintf(
                'A session\'s absolute lifetime is %d seconds; it is from %d to %d.',
                $seconds,
                self::LEAST_ABSOLUTE_LIFETIME,
                self::MOST_ABSOLUTE_LIFETIME,
            ));
        }

        if ($this->idle !== null && $this->idle > $seconds) {
            throw new InvalidArgumentException(sprintf(
                'A session\'s absolute lifetime is %d seconds, shorter than its idle lifetime of %d.',
                $seconds,
                $this->idle,
            ));
        }

        return $this->with(absoluteLifetime: $seconds);
    }

    /** @throws InvalidArgumentException when \$seconds is not from 1 minute to the absolute lifetime */
    public function withIdleLifetime(int $seconds): self
    {
        if ($seconds < self::LEAST_IDLE_LIFETIME || $seconds > $this->absoluteLifetime) {
            throw new InvalidArgumentException(sprintf(
                'A session\'s idle lifetime is %d seconds; it is from %d to the absolute lifetime, %d.',
                $seconds,
                self::LEAST_IDLE_LIFETIME,
                $this->absoluteLifetime,
            ));
        }

        return $this->with(idle: $seconds);
    }

    /** @throws InvalidArgumentException when \$base is not a local path, such as `/auth` */
    public function withBase(string $base): self
    {
        $trimmed = rtrim($base, '/');
        if (
            $trimmed === ''
            || preg_match('#^/[^/\\\\]#', $trimmed) !== 1
            || preg_match('#[\x00-\x20\x7F?\#\\\\]#', $trimmed) === 1
        ) {
            throw new InvalidArgumentException('The routes\' base is a local path, such as /auth.');
        }

        return $this->with(base: $trimmed);
    }

    /**
     * Where the browser lands once signed out, a local path as a return path is ({@see ReturnTo}): `/` then
     * neither `/` nor `\`, and no control character.
     *
     * @throws InvalidArgumentException when \$path is not a local path, such as `/goodbye`
     */
    public function withSignedOutPath(string $path): self
    {
        try {
            $local = ReturnTo::fromPath($path);
        } catch (InvalidArgumentException) {
            throw new InvalidArgumentException('signedOutPath is a local path, such as /.');
        }

        return $this->with(signedOutPath: $local->path);
    }

    /**
     * DPoP (RFC 9449) on, or off again: with it, each session's access token is bound to a key of its own, made at
     * sign-in. Sessions made before keep their `Bearer` token until they end.
     */
    public function withDpop(bool $on = true): self
    {
        return $this->with(dpop: $on);
    }

    /**
     * The algorithm the client is registered to have its ID tokens signed with (Registration's
     * `id_token_signed_response_alg`), `RS256` by default. ID tokens are held to it (OpenID Connect Core §3.1.3.7
     * step 7), and so are logout tokens, which are signed as ID tokens are (Back-Channel Logout 1.0 §2.4): a token in
     * any other algorithm is refused, even when one of the issuer's keys is for it. A sign-in begins only when
     * discovery advertises it, when it lists any (`id_token_signing_alg_values_supported`).
     *
     * @throws InvalidArgumentException when \$algorithm is not a key-pair algorithm the SDK verifies: never `none`,
     *         never a shared secret (`HS256`)
     */
    public function withIdTokenSigningAlgorithm(string $algorithm): self
    {
        if (!in_array($algorithm, Jws::ALGORITHMS, true)) {
            throw new InvalidArgumentException(
                'The ID token signing algorithm is one of ' . implode(', ', Jws::ALGORITHMS) . '.',
            );
        }

        return $this->with(idTokenSigningAlgorithm: $algorithm);
    }

    /**
     * Where the issuer sends the browser once signed out there too: `{appUrl}{signedOutPath}`, the
     * `post_logout_redirect_uri` to register as the client's.
     */
    public function signedOutUrl(): string
    {
        return $this->appUrl . $this->signedOutPath;
    }

    /** Where the issuer sends the browser back: `{appUrl}{base}/callback`, to be registered as the client's. */
    public function redirectUri(): string
    {
        return $this->appUrl . $this->base . '/callback';
    }

    /** Whether the cookies are `__Host-` and `Secure`: always, but over plain http to this machine. */
    public function secureCookies(): bool
    {
        return strtolower((string) parse_url($this->appUrl, PHP_URL_SCHEME)) === 'https';
    }

    /**
     * The secret, for the requests to the issuer only.
     *
     * @internal
     * @psalm-internal Clavia\Sdk
     */
    public function secret(): string
    {
        return $this->clientSecret;
    }

    /** @return array<string, mixed> */
    public function __debugInfo(): array
    {
        return [
            'issuer' => $this->issuer,
            'clientId' => $this->clientId,
            'clientSecret' => '[hidden]',
            'clientAuthentication' => $this->clientAuthentication,
            'appUrl' => $this->appUrl,
            'sessionKeys' => '[hidden]',
            'scopes' => $this->scopes,
            'audience' => $this->audience,
            'absoluteLifetime' => $this->absoluteLifetime,
            'idleLifetime' => $this->idleLifetime,
            'base' => $this->base,
            'signedOutPath' => $this->signedOutPath,
            'dpop' => $this->dpop,
            'idTokenSigningAlgorithm' => $this->idTokenSigningAlgorithm,
        ];
    }

    /** @param list<string>|null $scopes */
    private function with(
        ?array $scopes = null,
        ?string $audience = null,
        ?int $absoluteLifetime = null,
        ?string $base = null,
        ?int $idle = null,
        ?string $signedOutPath = null,
        ?bool $dpop = null,
        ?string $idTokenSigningAlgorithm = null,
    ): self {
        return new self(
            $this->issuer,
            $this->clientId,
            $this->clientSecret,
            $this->clientAuthentication,
            $this->appUrl,
            $this->sessionKeys,
            $scopes ?? $this->scopes,
            $audience ?? $this->audience,
            $absoluteLifetime ?? $this->absoluteLifetime,
            $base ?? $this->base,
            $idle ?? $this->idle,
            $signedOutPath ?? $this->signedOutPath,
            $dpop ?? $this->dpop,
            $idTokenSigningAlgorithm ?? $this->idTokenSigningAlgorithm,
        );
    }

    /** The application's origin, `scheme://host[:port]`, as the issuer's rules allow it. */
    private static function origin(Issuer $issuer, string $appUrl): string
    {
        $parts = parse_url($appUrl);
        if (
            !$issuer->permits($appUrl)
            || !is_array($parts)
            || isset($parts['query'])
            || !isset($parts['scheme'], $parts['host'])
            || (($parts['path'] ?? '/') !== '/' && ($parts['path'] ?? '') !== '')
            || str_contains($appUrl, '?')
        ) {
            throw new InvalidArgumentException(
                'The application\'s URL is its https origin, with no path, query, fragment or credentials '
                . '(plain http only to localhost, in development).',
            );
        }

        $scheme = strtolower($parts['scheme']);
        $port = $parts['port'] ?? null;
        // A browser leaves its scheme's default port out of Origin, and the sign-out compares Origin with this URL
        // exactly: written here, the port would refuse every sign-out. Refused, never repaired.
        if ($port === ($scheme === 'https' ? 443 : 80)) {
            throw new InvalidArgumentException(sprintf(
                'The application\'s URL leaves out its scheme\'s default port (%d): browsers do.',
                $port,
            ));
        }

        return $scheme . '://' . strtolower($parts['host']) . ($port === null ? '' : ':' . $port);
    }

    /** @param array<string, string>|null $variables */
    private static function variable(string $name, #[SensitiveParameter] ?array $variables): string
    {
        $value = $variables === null ? getenv($name) : ($variables[$name] ?? null);
        if (!is_string($value) || $value === '') {
            throw new InvalidArgumentException(sprintf('%s is not set.', $name));
        }

        return $value;
    }
}
