<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Application;

use InvalidArgumentException;

use function is_bool;
use function is_string;

/**
 * Who signed in, as userinfo describes them (OpenID Connect Core §5.1): their `sub`, and what the scopes released.
 * Read once, at sign-in, and kept with the session (clavia's `docs/design/sdks.md` §2 _Who the person is_).
 *
 * Example:
 *
 * ```php
 * $person = $session->person;
 * $person->sub;     // 'usr_…'
 * $person->email;   // 'ada@example.com', or null when the scope was not granted
 * ```
 */
final readonly class Person
{
    private function __construct(
        public string $sub,
        public ?string $name,
        public ?string $email,
        public ?bool $emailVerified,
        public ?string $picture,
    ) {
    }

    /**
     * The person userinfo's claims describe; a claim of the wrong type is left out.
     *
     * @param array<array-key, mixed> $claims
     * @throws InvalidArgumentException when there is no `sub`
     */
    public static function fromClaims(array $claims): self
    {
        $sub = $claims['sub'] ?? null;
        if (!is_string($sub) || $sub === '') {
            throw new InvalidArgumentException('A person has a sub.');
        }
        /** @var mixed $verified */
        $verified = $claims['email_verified'] ?? null;

        return new self(
            $sub,
            self::string($claims, 'name'),
            self::string($claims, 'email'),
            is_bool($verified) ? $verified : null,
            self::string($claims, 'picture'),
        );
    }

    /** @return array{sub: string, name: ?string, email: ?string, email_verified: ?bool, picture: ?string} */
    public function toClaims(): array
    {
        return [
            'sub' => $this->sub,
            'name' => $this->name,
            'email' => $this->email,
            'email_verified' => $this->emailVerified,
            'picture' => $this->picture,
        ];
    }

    /** @param array<array-key, mixed> $claims */
    private static function string(array $claims, string $name): ?string
    {
        /** @var mixed $value */
        $value = $claims[$name] ?? null;

        return is_string($value) ? $value : null;
    }
}
