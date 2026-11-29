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
 * How a confidential client proves itself to the issuer (OpenID Connect Core §9, RFC 6749 §2.3.1): as it is
 * registered at Clavia. A secret in the `Authorization` header (`client_secret_basic`, the default) or in the form
 * (`client_secret_post`).
 *
 * Example:
 *
 * ```php
 * $introspection = Introspection::asClient('reports-api', $secret, ClientAuthentication::ClientSecretPost);
 * ```
 */
enum ClientAuthentication: string
{
    case ClientSecretBasic = 'client_secret_basic';
    case ClientSecretPost = 'client_secret_post';
}
