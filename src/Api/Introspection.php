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
use InvalidArgumentException;
use SensitiveParameter;

/**
 * How an API asks the issuer's introspection endpoint (RFC 7662) about a token: as a client of the issuer with a
 * secret, registered for this API. Without it, a token that is not a JWT is refused.
 *
 * An answer is kept only when the API says so (`cacheFor`, at most 60 seconds): keeping it delays a revocation by as
 * much. `forEveryToken()` sends JWTs there too, so that a revocation is seen at once.
 *
 * The secret is never shown: not by `var_dump()`, not by `print_r()`, not in an exception.
 *
 * Example:
 *
 * ```php
 * $introspection = Introspection::asClient('reports-api', $secret)->cachedFor(30);
 * ```
 */
final readonly class Introspection
{
    /** The longest an answer may be kept. */
    public const int MOST_CACHE_SECONDS = 60;

    private function __construct(
        public string $clientId,
        private string $clientSecret,
        public ClientAuthentication $authentication,
        public int $cacheFor,
        public bool $always,
    ) {
    }

    /** @throws InvalidArgumentException when the client id or the secret is empty */
    public static function asClient(
        string $clientId,
        #[SensitiveParameter] string $clientSecret,
        ClientAuthentication $authentication = ClientAuthentication::ClientSecretBasic,
    ): self {
        if ($clientId === '' || $clientSecret === '') {
            throw new InvalidArgumentException('Introspection takes a client id and a client secret.');
        }

        return new self($clientId, $clientSecret, $authentication, 0, false);
    }

    /**
     * Active answers kept for \$seconds, at most until the token's `exp`.
     *
     * @throws InvalidArgumentException when \$seconds is not between 0 and 60
     */
    public function cachedFor(int $seconds): self
    {
        if ($seconds < 0 || $seconds > self::MOST_CACHE_SECONDS) {
            throw new InvalidArgumentException('Introspection answers are kept from 0 to 60 seconds.');
        }

        return new self($this->clientId, $this->clientSecret, $this->authentication, $seconds, $this->always);
    }

    /** Every token introspected, JWTs included. */
    public function forEveryToken(): self
    {
        return new self($this->clientId, $this->clientSecret, $this->authentication, $this->cacheFor, true);
    }

    /**
     * The secret, for the request to the issuer only.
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
            'clientId' => $this->clientId,
            'clientSecret' => '[hidden]',
            'authentication' => $this->authentication,
            'cacheFor' => $this->cacheFor,
            'always' => $this->always,
        ];
    }
}
