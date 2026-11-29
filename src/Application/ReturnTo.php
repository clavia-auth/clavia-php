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

use function preg_match;
use function str_starts_with;

/**
 * Where a person lands once signed in: a local path, checked when the sign-in starts, then kept in the sign-in
 * attempt and never in a URL again (clavia's `docs/design/sdks.md` §2 _Return path_). It starts with `/`, not
 * followed by `/` or `\` (which a browser reads as another host), and holds no control character. Anything else is
 * refused, never repaired: an open redirect after sign-in is the classic phishing aid.
 *
 * Example:
 *
 * ```php
 * $returnTo = ReturnTo::fromPath('/reports?year=2026');
 * ReturnTo::fromPath('//evil.example');   // InvalidArgumentException
 * ```
 */
final readonly class ReturnTo
{
    private function __construct(public string $path)
    {
    }

    /** @throws InvalidArgumentException when \$path is not a local path */
    public static function fromPath(string $path): self
    {
        if (
            !str_starts_with($path, '/')
            || preg_match('#^/[/\\\\]#', $path) === 1
            || preg_match('/[\x00-\x1F\x7F]/', $path) === 1
        ) {
            throw new InvalidArgumentException('A return path is a local path: "/" then neither "/" nor "\\".');
        }

        return new self($path);
    }

    /** The application's root. */
    public static function root(): self
    {
        return new self('/');
    }
}
