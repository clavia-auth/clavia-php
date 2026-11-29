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

/**
 * What a {@see SessionStore} indexes a session by, so that back-channel logout ends it: the issuer's `sid`, and
 * the person's `sub`. A store names nobody but by these.
 *
 * Example:
 *
 * ```php
 * $store->create($handle->digest(), $sealed, $ttl, SessionIndex::of($session->sid, $session->person->sub));
 * ```
 */
final readonly class SessionIndex
{
    private function __construct(public ?string $sid, public string $sub)
    {
    }

    /** @throws InvalidArgumentException when the sub is empty */
    public static function of(?string $sid, string $sub): self
    {
        if ($sub === '') {
            throw new InvalidArgumentException('A session is indexed by its person\'s sub.');
        }

        return new self($sid === '' ? null : $sid, $sub);
    }
}
