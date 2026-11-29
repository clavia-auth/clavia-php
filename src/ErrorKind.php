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
 * The kinds of {@see ClaviaError}, one per error class: the closed set an application matches on. Each value is
 * the class's short name, the `_tag` the JavaScript SDKs give the same error.
 *
 * Example:
 *
 * ```php
 * $status = match ($error->kind()) {
 *     ErrorKind::IssuerUnavailable => StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE,
 *     ErrorKind::TokenRefused => StatusCodeInterface::STATUS_UNAUTHORIZED, // or $error->status()
 *     ErrorKind::SignInRefused => StatusCodeInterface::STATUS_BAD_GATEWAY,  // or $error->status()
 *     ErrorKind::StepUpRequired => StatusCodeInterface::STATUS_SEE_OTHER,  // to $error->signInPath(…)
 *     ErrorKind::ManagementError => StatusCodeInterface::STATUS_BAD_GATEWAY,
 * };
 * ```
 */
enum ErrorKind: string
{
    /** The issuer could not be reached, or answered with something the SDK cannot use: {@see IssuerUnavailable}. */
    case IssuerUnavailable = 'IssuerUnavailable';

    /** An API refused a request's credentials: {@see Api\TokenRefused}. */
    case TokenRefused = 'TokenRefused';

    /** A sign-in did not complete: {@see Application\SignInRefused}. */
    case SignInRefused = 'SignInRefused';

    /** An API asked for a stronger sign-in (RFC 9470 §3): {@see Application\StepUpRequired}. */
    case StepUpRequired = 'StepUpRequired';

    /** The Management API refused a call, or could not be reached: {@see Management\ManagementError}. */
    case ManagementError = 'ManagementError';
}
