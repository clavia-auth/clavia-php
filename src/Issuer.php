<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk;

use InvalidArgumentException;

use function filter_var;
use function getenv;
use function in_array;
use function is_string;
use function parse_url;
use function rtrim;
use function sprintf;

use const FILTER_VALIDATE_URL;
use const PHP_URL_QUERY;

/**
 * The issuer: the one URL the SDK is configured with, from which it finds every endpoint (OpenID Connect Discovery
 * §4). It is https; plain http is accepted only to this machine (`localhost`, `127.0.0.1`, `[::1]`), and only
 * when the environment is said to be {@see Environment::Development}. It carries no query, no fragment and no
 * credentials, and is kept exactly as given: the discovery document's `issuer`, and later every token's `iss`,
 * must equal it character for character.
 *
 * The `CLAVIA_ISSUER` environment variable is read by {@see Issuer::fromEnvironment()} only; nothing else in the
 * SDK reads the environment.
 *
 * Example:
 *
 * ```php
 * $issuer = Issuer::fromUrl('https://auth.example.com');
 * $issuer = Issuer::fromUrl('http://localhost:8080', Environment::Development);
 * $issuer = Issuer::fromEnvironment();                        // CLAVIA_ISSUER
 * ```
 */
final readonly class Issuer
{
    /** The environment variable {@see Issuer::fromEnvironment()} reads. */
    public const string VARIABLE = 'CLAVIA_ISSUER';

    /** The hosts plain http may reach, in development only. */
    private const array LOOPBACK = ['localhost', '127.0.0.1', '[::1]'];

    private function __construct(public string $url, public Environment $environment)
    {
    }

    /**
     * @throws InvalidArgumentException when $url is not an https URL (or, in development, http to this machine),
     *         or carries a query, a fragment or credentials
     */
    public static function fromUrl(string $url, Environment $environment = Environment::Production): self
    {
        if (!self::allowed($url, $environment)) {
            // The URL itself stays out of the message: a refused one may carry credentials.
            throw new InvalidArgumentException(
                'The issuer must be an https URL (plain http only to localhost, in development), '
                . 'with no query, fragment or credentials.',
            );
        }
        if (parse_url($url, PHP_URL_QUERY) !== null) {
            throw new InvalidArgumentException('The issuer must carry no query.');
        }

        return new self($url, $environment);
    }

    /**
     * The issuer named by `CLAVIA_ISSUER`, from $variables when given (for tests), from the process's
     * environment otherwise.
     *
     * @param array<string, string>|null $variables
     * @throws InvalidArgumentException when the variable is missing, empty or not an issuer
     */
    public static function fromEnvironment(
        Environment $environment = Environment::Production,
        ?array $variables = null,
    ): self {
        $url = $variables === null ? getenv(self::VARIABLE) : ($variables[self::VARIABLE] ?? null);
        if (!is_string($url) || $url === '') {
            throw new InvalidArgumentException(sprintf('%s is not set.', self::VARIABLE));
        }

        return self::fromUrl($url, $environment);
    }

    /** Where the discovery document is: the issuer, without a trailing `/`, then the well-known path (§4.1). */
    public function discoveryUrl(): string
    {
        return rtrim($this->url, '/') . '/.well-known/openid-configuration';
    }

    /**
     * Whether the SDK may call $url: https, or plain http to this machine in development, with no fragment and
     * no credentials. Every endpoint the discovery document names is held to it.
     */
    public function permits(string $url): bool
    {
        return self::allowed($url, $this->environment);
    }

    private static function allowed(string $url, Environment $environment): bool
    {
        if (filter_var($url, FILTER_VALIDATE_URL) === false) {
            return false;
        }
        $parts = parse_url($url);
        if (
            !isset($parts['scheme'], $parts['host'])
            || isset($parts['user'])
            || isset($parts['pass'])
            || isset($parts['fragment'])
        ) {
            return false;
        }

        return $parts['scheme'] === 'https'
            || (
                $parts['scheme'] === 'http'
                && $environment === Environment::Development
                && in_array($parts['host'], self::LOOPBACK, true)
            );
    }
}
