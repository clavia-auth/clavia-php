<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Management;

use Clavia\Sdk\ClientAuthentication;
use Clavia\Sdk\Discovery;
use Clavia\Sdk\Internal\IssuerHttp;
use Clavia\Sdk\IssuerProblem;
use Clavia\Sdk\IssuerUnavailable;
use InvalidArgumentException;
use SensitiveParameter;

use function base64_encode;
use function hash;
use function implode;
use function is_array;
use function is_int;
use function is_string;
use function preg_match;
use function strtolower;
use function urlencode;

/**
 * The client's own access token for the Management API, by the client credentials grant (RFC 6749 §4.4), from the
 * token endpoint the issuer's discovery document names (OpenID Connect Discovery §3), for the API's `audience` as
 * given, never worked out from the issuer (clavia's `docs/design/sdks.md` §2, _Management token_, §5.7).
 *
 * The token is kept until a minute before it expires (its `expires_in`): in the PSR-16 cache the {@see Discovery}
 * was given, so every process shares it, and in this object's memory. A token that expires within the minute is used
 * for the call it was fetched for and not kept. A machine token has no refresh token: when two processes fetch one
 * at once, that is waste, never a replay. A `401` to a call forgets the token it was refused, so the next call takes
 * a new one ({@see ManagementClient}).
 *
 * The token endpoint is called as every endpoint of the issuer is: over https, following no redirect. A refusal is
 * an {@see IssuerUnavailable} with the endpoint `token_endpoint` and the OAuth 2.0 `error` code
 * (`invalid_client`), never its description. Neither the secret nor the token is shown by `var_dump()`, by
 * `print_r()` or in an exception; the token is kept in the cache, so give the {@see Discovery} a cache only this
 * application reads.
 *
 * Example:
 *
 * ```php
 * $credentials = new ClientCredentials(
 *     $discovery,
 *     'https://management.example.com/api/v1/',     // the API's identifier, with its slash
 *     $clientId,
 *     $clientSecret,
 *     ClientAuthentication::ClientSecretBasic,     // as the client is registered
 *     ['read:users', 'create:users'],             // by default none is named, and the client's grant applies
 * );
 * $clavia = new ManagementClient('https://management.example.com/api/v1', $credentials);
 * ```
 */
final class ClientCredentials
{
    /** A token is renewed this long before it expires. */
    public const int AHEAD_SECONDS = 60;

    /** The endpoint a failure names. */
    private const string ENDPOINT = 'token_endpoint';

    /** An OAuth 2.0 scope token (RFC 6749 §3.3). */
    private const string SCOPE = '/^[\x21\x23-\x5B\x5D-\x7E]+$/D';

    private readonly IssuerHttp $http;

    /** The key the token is cached under, for this client, audience and scopes. */
    private readonly string $cacheName;

    /** @var array{value: string, until: int}|null */
    private ?array $token = null;

    /**
     * @param string $audience the Management API's identifier: `https://management.{domain}/api/v1/` by default,
     *        with its slash, and whatever `CLAVIA_MANAGEMENT_API_IDENTIFIER` renames it to
     * @param string $clientId a confidential client granted on the Management API
     * @param list<string> $scopes the scopes to ask for, such as `read:users`; by default none is named, and the
     *        client's grant applies
     * @throws InvalidArgumentException when the audience, the client id or the secret is empty, or a scope is not one
     */
    public function __construct(
        private readonly Discovery $discovery,
        private readonly string $audience,
        private readonly string $clientId,
        #[SensitiveParameter] private readonly string $clientSecret,
        private readonly ClientAuthentication $authentication = ClientAuthentication::ClientSecretBasic,
        private readonly array $scopes = [],
    ) {
        if ($audience === '' || $clientId === '' || $clientSecret === '') {
            throw new InvalidArgumentException('Client credentials take an audience, a client id and a client secret.');
        }
        foreach ($scopes as $scope) {
            if (preg_match(self::SCOPE, $scope) !== 1) {
                throw new InvalidArgumentException('A scope is one word of visible characters, such as read:users.');
            }
        }
        $this->http = $discovery->http();
        $this->cacheName = 'management_token.' . hash('sha256', implode("\n", [$clientId, $audience, ...$scopes]));
    }

    /**
     * A token good for at least another minute: the one kept, or a new one.
     *
     * @throws IssuerUnavailable when the issuer cannot be reached, or refuses the client (`errorCode`)
     */
    public function token(): string
    {
        $now = $this->http->now();
        if ($this->token !== null && $now < $this->token['until']) {
            return $this->token['value'];
        }
        /** @var mixed $cached */
        $cached = $this->http->cached($this->cacheName);
        /** @var mixed $value */
        $value = is_array($cached) ? ($cached['value'] ?? null) : null;
        /** @var mixed $until */
        $until = is_array($cached) ? ($cached['until'] ?? null) : null;
        if (is_string($value) && is_int($until) && $now < $until) {
            $this->token = ['value' => $value, 'until' => $until];

            return $value;
        }

        return $this->fetch($now);
    }

    /**
     * Forgets \$value if it is still the token kept, so the next {@see ClientCredentials::token()} fetches another.
     * A token already replaced is left alone: calls refused with the same token renew it once.
     *
     * @internal
     * @psalm-internal Clavia\Sdk
     */
    public function forget(#[SensitiveParameter] string $value): void
    {
        if ($this->token !== null && $this->token['value'] === $value) {
            $this->token = null;
        }
        /** @var mixed $cached */
        $cached = $this->http->cached($this->cacheName);
        if (is_array($cached) && ($cached['value'] ?? null) === $value) {
            $this->http->forget($this->cacheName);
        }
    }

    /**
     * What every call goes through: the PSR-18 client, the PSR-17 factories, the clock and the logger.
     *
     * @internal
     * @psalm-internal Clavia\Sdk
     */
    public function http(): IssuerHttp
    {
        return $this->http;
    }

    /** @return array<string, mixed> */
    public function __debugInfo(): array
    {
        return [
            'issuer' => $this->http->issuer->url,
            'audience' => $this->audience,
            'clientId' => $this->clientId,
            'clientSecret' => '[hidden]',
            'authentication' => $this->authentication,
            'scopes' => $this->scopes,
            'token' => $this->token === null ? null : '[hidden]',
        ];
    }

    /** @throws IssuerUnavailable */
    private function fetch(int $now): string
    {
        $endpoint = $this->discovery->document()->endpoint(self::ENDPOINT);
        if ($endpoint === null) {
            throw $this->http->failed(new IssuerUnavailable(self::ENDPOINT, IssuerProblem::Malformed));
        }
        $form = ['grant_type' => 'client_credentials', 'audience' => $this->audience];
        if ($this->scopes !== []) {
            $form['scope'] = implode(' ', $this->scopes);
        }
        $headers = [];
        if ($this->authentication === ClientAuthentication::ClientSecretPost) {
            $form['client_id'] = $this->clientId;
            $form['client_secret'] = $this->clientSecret;
        } else {
            // Each half form-urlencoded before it is joined (RFC 6749 §2.3.1).
            $headers['Authorization'] = 'Basic '
                . base64_encode(urlencode($this->clientId) . ':' . urlencode($this->clientSecret));
        }

        [$answer] = $this->http->postForm(self::ENDPOINT, $endpoint, $form, $headers);
        /** @var mixed $value */
        $value = $answer['access_token'] ?? null;
        /** @var mixed $type */
        $type = $answer['token_type'] ?? null;
        /** @var mixed $lifetime */
        $lifetime = $answer['expires_in'] ?? null;
        // A token to send as `Bearer` (RFC 6750); a client registered for DPoP-bound tokens is not one this takes.
        if (!is_string($value) || $value === '' || !is_string($type) || strtolower($type) !== 'bearer') {
            throw $this->http->failed(new IssuerUnavailable(self::ENDPOINT, IssuerProblem::Malformed));
        }
        $seconds = is_int($lifetime) ? $lifetime - self::AHEAD_SECONDS : 0;
        if ($seconds > 0) {
            $this->token = ['value' => $value, 'until' => $now + $seconds];
            $this->http->cache($this->cacheName, $this->token, $seconds);
        } else {
            $this->token = null;
        }

        return $value;
    }
}
