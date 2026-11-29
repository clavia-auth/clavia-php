<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Management;

use InvalidArgumentException;

/**
 * One violation a problem document lists (its `errors[]`): where, a `pointer` into the request body (RFC 6901) or the
 * `parameter` at fault, and why, for a person to read.
 *
 * Example:
 *
 * ```php
 * foreach ($error->errors as $problem) {
 *     $form->fail($problem->pointer ?? $problem->parameter ?? '', $problem->detail);   // '/email', 'Not an address.'
 * }
 * ```
 */
final readonly class ProblemDetail
{
    private function __construct(public string $detail, public ?string $pointer, public ?string $parameter)
    {
    }

    /** @throws InvalidArgumentException when \$detail is empty */
    public static function of(string $detail, ?string $pointer = null, ?string $parameter = null): self
    {
        if ($detail === '') {
            throw new InvalidArgumentException('A problem detail says what is wrong.');
        }

        return new self($detail, $pointer, $parameter);
    }
}
