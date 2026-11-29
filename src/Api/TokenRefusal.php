<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Api;

use Fig\Http\Message\StatusCodeInterface;

/**
 * Why an API refused a request's credentials, and the status it answers with (RFC 6750 §3.1, RFC 9470 §3).
 *
 * Example:
 *
 * ```php
 * if ($refused->reason === TokenRefusal::InsufficientScope) {
 *     // 403: the token is good, but not for this route
 * }
 * ```
 */
enum TokenRefusal: string
{
    /** No credentials the API reads: no `Authorization` header, or another scheme. A bare challenge. */
    case Missing = 'missing';
    /** Credentials that cannot be read: a malformed header, or more than one. */
    case InvalidRequest = 'invalid_request';
    /**
     * A token that is not this issuer's, not for this API, expired, revoked, of the wrong type, or presented under
     * the wrong scheme.
     */
    case InvalidToken = 'invalid_token';
    /** A DPoP proof missing, malformed, replayed, or not for this request or this token's key (RFC 9449 §7.1). */
    case InvalidDpopProof = 'invalid_dpop_proof';
    /** The token lacks a scope the route requires. */
    case InsufficientScope = 'insufficient_scope';
    /** The person signed in at a lower level than the route requires, or too long ago (RFC 9470 §3). */
    case InsufficientUserAuthentication = 'insufficient_user_authentication';
    /** The issuer could not be reached to check the token: not the caller's fault. */
    case Unavailable = 'unavailable';

    public function status(): int
    {
        return match ($this) {
            self::Missing,
            self::InvalidToken,
            self::InvalidDpopProof,
            self::InsufficientUserAuthentication => StatusCodeInterface::STATUS_UNAUTHORIZED,
            self::InvalidRequest => StatusCodeInterface::STATUS_BAD_REQUEST,
            self::InsufficientScope => StatusCodeInterface::STATUS_FORBIDDEN,
            self::Unavailable => StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE,
        };
    }

    /** The `error` the challenge and the body carry; none for missing credentials (RFC 6750 §3.1), or an outage. */
    public function error(): ?string
    {
        return $this === self::Missing || $this === self::Unavailable ? null : $this->value;
    }
}
