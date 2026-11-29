<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Api;

/**
 * How an {@see AccessToken} was checked: verified here, from its signature (RFC 9068), or asked of the issuer's
 * introspection endpoint (RFC 7662).
 *
 * Example:
 *
 * ```php
 * if ($token->checkedBy === CheckedBy::Introspection) {
 *     // the issuer said it was active a moment ago: a revocation is already seen
 * }
 * ```
 */
enum CheckedBy: string
{
    case Jwt = 'jwt';
    case Introspection = 'introspection';
}
