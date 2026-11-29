<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk;

/**
 * What went wrong when the SDK called one of the issuer's endpoints: the reason an {@see IssuerUnavailable} gives,
 * and the one its log line carries.
 *
 * Example:
 *
 * ```php
 * if ($error instanceof IssuerUnavailable && $error->problem === IssuerProblem::IssuerMismatch) {
 *     // The configured issuer is not the one the server says it is: a setting to fix, not an outage.
 * }
 * ```
 */
enum IssuerProblem: string
{
    /** The client could not send the request or read the response (PSR-18 `ClientExceptionInterface`). */
    case Unreachable = 'unreachable';
    /** A `3xx`: the SDK follows no redirect. */
    case Redirected = 'redirected';
    /** A status other than `200`. */
    case UnexpectedStatus = 'unexpected_status';
    /** A body that is not a JSON object, or a media type that is not JSON. */
    case NotJson = 'not_json';
    /** JSON, but not the document expected: a member missing or of the wrong type, an endpoint not https. */
    case Malformed = 'malformed';
    /** The discovery document names another issuer than the one configured (OpenID Connect Discovery §4.3). */
    case IssuerMismatch = 'issuer_mismatch';
    /** A URL the SDK would not call: not https, or not the issuer's. */
    case InsecureUrl = 'insecure_url';
    /** The last call failed less than a minute ago and nothing usable is kept: the SDK waits before calling again. */
    case Throttled = 'throttled';
}
