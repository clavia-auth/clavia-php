<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Application;

use Fig\Http\Message\StatusCodeInterface;

/**
 * Why a sign-in did not complete (clavia's `docs/design/sdks.md` §2, _Errors_), each with the status a page about
 * it answers with.
 *
 * Example:
 *
 * ```php
 * $message = $refused->reason === SignInRefusal::AccessDenied ? 'You declined to sign in.' : 'Sign-in failed.';
 * ```
 */
enum SignInRefusal: string
{
    /** The callback reached a browser that did not start the attempt, or the attempt is unknown or spent. */
    case UnknownAttempt = 'unknown_attempt';

    /** The person, or the issuer on their behalf, or the application's `onSignedIn` hook, refused. */
    case AccessDenied = 'access_denied';

    /** Anything else the issuer answered: an error, or an answer that did not check out. */
    case ProviderError = 'provider_error';

    /** The issuer could not be reached. */
    case Unreachable = 'unreachable';

    /** The status of a page about this refusal: `400`, `403`, `502` or `503`. */
    public function status(): int
    {
        return match ($this) {
            self::UnknownAttempt => StatusCodeInterface::STATUS_BAD_REQUEST,
            self::AccessDenied => StatusCodeInterface::STATUS_FORBIDDEN,
            self::ProviderError => StatusCodeInterface::STATUS_BAD_GATEWAY,
            self::Unreachable => StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE,
        };
    }
}
