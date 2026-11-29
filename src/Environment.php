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
 * Where the SDK runs. Production is the default everywhere; development is said explicitly, and only it allows
 * plain http, to this machine alone (`localhost`, `127.0.0.1`, `[::1]`).
 *
 * Example:
 *
 * ```php
 * $issuer = Issuer::fromUrl('http://localhost:8080', Environment::Development);
 * ```
 */
enum Environment
{
    case Production;
    case Development;
}
