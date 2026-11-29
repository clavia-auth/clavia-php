<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Api;

use InvalidArgumentException;

use function array_values;
use function preg_match;
use function sprintf;

/**
 * What a route requires of an access token, beyond being good for this API: scopes it must all carry, `acr` values
 * one of which the sign-in must have reached, and how recent that sign-in must be (`auth_time`, RFC 9470 §3).
 *
 * Example:
 *
 * ```php
 * $read = Requirements::scopes('read:reports');
 * $export = Requirements::scopes('read:reports', 'export:reports')
 *     ->withAcr('urn:clavia:mfa')
 *     ->withMaxAge(300);
 * ```
 */
final readonly class Requirements
{
    /**
     * RFC 6749 §3.3's `scope-token`, which `acr` values are held to as well: they are written, quoted, into the
     * challenge.
     */
    private const string TOKEN = '/^[\x21\x23-\x5B\x5D-\x7E]+$/D';

    /**
     * @param list<string> $scopes
     * @param list<string> $acr
     */
    private function __construct(public array $scopes, public array $acr, public ?int $maxAge)
    {
    }

    /** No scope, no level: any token good for this API. */
    public static function none(): self
    {
        return new self([], [], null);
    }

    /** @throws InvalidArgumentException when a scope is not an RFC 6749 §3.3 `scope-token` */
    public static function scopes(string ...$scopes): self
    {
        return new self(self::tokens('scope', $scopes), [], null);
    }

    /**
     * The `acr` values one of which the sign-in must have reached; `401 insufficient_user_authentication` names
     * them otherwise, so that the client sends the person through a step-up. A client acting as itself
     * ({@see AccessToken::$machine}) has no person to step up, and is not held to it.
     *
     * @throws InvalidArgumentException when there is none, or one holds a space, a quote or a backslash
     */
    public function withAcr(string ...$values): self
    {
        if ($values === []) {
            throw new InvalidArgumentException('withAcr() takes at least one acr value.');
        }

        return new self($this->scopes, self::tokens('acr value', $values), $this->maxAge);
    }

    /**
     * How recent the sign-in must be, in seconds; refused as `insufficient_user_authentication` with `max_age`. A
     * client acting as itself is not held to it either.
     *
     * @throws InvalidArgumentException when \$seconds is negative
     */
    public function withMaxAge(int $seconds): self
    {
        if ($seconds < 0) {
            throw new InvalidArgumentException('The max age is a number of seconds, 0 or more.');
        }

        return new self($this->scopes, $this->acr, $seconds);
    }

    /**
     * @param array<array-key, string> $values
     * @return list<string>
     */
    private static function tokens(string $name, array $values): array
    {
        foreach ($values as $value) {
            if (preg_match(self::TOKEN, $value) !== 1) {
                throw new InvalidArgumentException(sprintf(
                    'A %s is printable ASCII, with no space, quote or backslash.',
                    $name,
                ));
            }
        }

        return array_values($values);
    }
}
