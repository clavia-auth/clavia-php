<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Internal;

use function base64_decode;
use function base64_encode;
use function preg_match;
use function rtrim;
use function strtr;

/**
 * Base64url without padding (RFC 4648 §5), as JOSE and the SDK's handles and sealed records use it.
 *
 * @internal
 * @psalm-internal Clavia\Sdk
 */
final class Base64Url
{
    public static function encode(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    /** The bytes \$value encodes, or null when it is not base64url (padding, another alphabet, a stray character). */
    public static function decode(string $value): ?string
    {
        if (preg_match('/^[A-Za-z0-9_-]*$/D', $value) !== 1) {
            return null;
        }
        $bytes = base64_decode(strtr($value, '-_', '+/'), true);

        return $bytes === false ? null : $bytes;
    }
}
