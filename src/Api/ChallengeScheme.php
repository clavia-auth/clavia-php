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
 * The scheme a refusal challenges with (RFC 9449 §7.1): the one the request used, or both when it sent no
 * credentials the API reads, so that a client may come back with either.
 *
 * Example:
 *
 * ```php
 * $refused->scheme === ChallengeScheme::DPoP;   // WWW-Authenticate: DPoP error="invalid_dpop_proof", algs="…"
 * ```
 */
enum ChallengeScheme
{
    case Bearer;
    case DPoP;
    case Both;
}
