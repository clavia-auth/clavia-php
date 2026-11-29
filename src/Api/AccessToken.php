<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Api;

use function array_filter;
use function array_values;
use function explode;
use function in_array;
use function is_array;
use function is_int;
use function is_string;

/**
 * An access token the API accepted: who it acts for, and what it allows. {@see RequireAccessToken} adds it to the
 * request as the attribute named `AccessToken::class`.
 *
 * Example:
 *
 * ```php
 * $token = $request->getAttribute(AccessToken::class);
 * assert($token instanceof AccessToken);
 * $token->sub;                       // 'user_2x…', or null for a client acting as itself
 * $token->machine;                   // true for a client acting as itself (its sub is its client_id)
 * $token->hasScope('read:reports');  // true
 * $token->claims['tenant'] ?? null;  // any other claim, as read
 * ```
 */
final readonly class AccessToken
{
    /**
     * @param list<string> $scopes
     * @param array<string, mixed> $claims
     */
    private function __construct(
        /** The person, or null for a client acting as itself (its `sub` is its `client_id`, RFC 9068 §2.2). */
        public ?string $sub,
        /** The client the token was issued to; null when an introspection answer does not say. */
        public ?string $clientId,
        /**
         * Whether it is a client acting as itself: its `sub` is its `client_id` (RFC 9068 §2.2), both given. A
         * route's level and sign-in age concern a person, so they don't apply to it (clavia's `docs/design/sdks.md`
         * §2, _Step-up and machine tokens_). A token with no `sub` is no machine: its absence proves nothing.
         */
        public bool $machine,
        public array $scopes,
        /** When the person signed in (`auth_time`), in seconds since the epoch, or null. */
        public ?int $authTime,
        /** The level of that sign-in (`acr`), or null. */
        public ?string $acr,
        /** The thumbprint of the key the token is bound to (`cnf.jkt`, RFC 9449 §6), or null for a bearer token. */
        public ?string $jkt,
        /** When the token expires (`exp`), in seconds since the epoch, or null. */
        public ?int $expiresAt,
        public CheckedBy $checkedBy,
        /** Every claim as read, the ones above included. */
        public array $claims,
    ) {
    }

    /**
     * The token whose claims are \$claims: from a verified JWT's payload, or from an active introspection answer.
     *
     * @param array<string, mixed> $claims
     */
    public static function fromClaims(array $claims, CheckedBy $checkedBy): self
    {
        $clientId = self::string($claims, 'client_id');
        $sub = self::string($claims, 'sub');
        /** @var mixed $cnf */
        $cnf = $claims['cnf'] ?? null;
        $scope = self::string($claims, 'scope') ?? '';

        return new self(
            $sub !== null && $sub !== '' && $sub !== $clientId ? $sub : null,
            $clientId,
            // On positive evidence only: both given, and equal.
            $clientId !== null && $clientId !== '' && $sub === $clientId,
            array_values(array_filter(explode(' ', $scope), static fn (string $s): bool => $s !== '')),
            self::int($claims, 'auth_time'),
            self::string($claims, 'acr'),
            is_array($cnf) ? self::string($cnf, 'jkt') : null,
            self::int($claims, 'exp'),
            $checkedBy,
            $claims,
        );
    }

    public function hasScope(string $scope): bool
    {
        return in_array($scope, $this->scopes, true);
    }

    /** @param array<array-key, mixed> $claims */
    private static function string(array $claims, string $name): ?string
    {
        /** @var mixed $value */
        $value = $claims[$name] ?? null;

        return is_string($value) ? $value : null;
    }

    /** @param array<array-key, mixed> $claims */
    private static function int(array $claims, string $name): ?int
    {
        /** @var mixed $value */
        $value = $claims[$name] ?? null;

        return is_int($value) ? $value : null;
    }
}
