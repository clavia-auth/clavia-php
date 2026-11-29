<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Application;

use Clavia\Sdk\Internal\Base64Url;
use SensitiveParameter;

use function hash;
use function preg_match;
use function random_bytes;
use function strlen;

/**
 * What the browser holds for its session: 256 random bits, base64url, in one cookie. The store keeps the session
 * under the handle's SHA-256 {@see Handle::digest()} and never sees the handle (clavia's `docs/design/sdks.md` §2
 * _Where the session lives_, §7 _A leaked store opens nothing_). A new one is made at every sign-in; one a browser
 * brings is checked for its shape before anything is looked up.
 *
 * Example:
 *
 * ```php
 * $handle = Handle::new();                              // at sign-in
 * $handle = Handle::fromCookie($cookies['__Host-clavia_session'] ?? null);   // null when it is not one
 * $store->read($handle->digest());
 * ```
 */
final readonly class Handle
{
    private function __construct(public string $value)
    {
    }

    /** A new handle, never one a browser brought. */
    public static function new(): self
    {
        return new self(Base64Url::encode(random_bytes(32)));
    }

    /**
     * The handle a cookie holds, or null when it is not one: 43 base64url characters, 32 bytes, in the one encoding
     * a handle has (the last character's spare bits zero), so two cookies never stand for the same bytes.
     */
    public static function fromCookie(#[SensitiveParameter] ?string $value): ?self
    {
        if ($value === null || preg_match('/^[A-Za-z0-9_-]{43}$/D', $value) !== 1) {
            return null;
        }
        $bytes = Base64Url::decode($value);

        $canonical = $bytes !== null && strlen($bytes) === 32 && Base64Url::encode($bytes) === $value;

        return $canonical ? new self($value) : null;
    }

    /** What the session is kept under: the handle's SHA-256, base64url. */
    public function digest(): string
    {
        return Base64Url::encode(hash('sha256', $this->value, true));
    }

    /** @return array<string, string> */
    public function __debugInfo(): array
    {
        return ['value' => '[hidden]'];
    }
}
