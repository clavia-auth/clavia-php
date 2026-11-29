<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Internal;

use function array_pop;
use function chr;
use function ctype_alnum;
use function explode;
use function hexdec;
use function implode;
use function in_array;
use function is_array;
use function parse_url;
use function preg_replace_callback;
use function str_starts_with;
use function strtolower;
use function strtoupper;
use function substr;

/**
 * URLs compared as RFC 3986 §6.2.2 says: scheme and host without case, the scheme's default port written or not,
 * percent-encodings in upper case, unreserved characters decoded, dot segments removed; an empty path is `/`.
 *
 * @internal
 * @psalm-internal Clavia\Sdk
 */
final class Url
{
    /**
     * Whether \$a and \$b name the same resource: scheme, host, port and path, normalised; query, fragment and
     * credentials are not compared (RFC 9449 §4.3 check 9).
     */
    public static function sameResource(string $a, string $b): bool
    {
        $a = self::resource($a);

        return $a !== null && $a === self::resource($b);
    }

    /** `scheme://host[:port]` and the path, normalised; null for anything but an absolute http(s) URL. */
    public static function resource(string $url): ?string
    {
        $parts = parse_url($url);
        if (!is_array($parts) || !isset($parts['scheme'], $parts['host']) || $parts['host'] === '') {
            return null;
        }
        $scheme = strtolower($parts['scheme']);
        $default = match ($scheme) {
            'https' => 443,
            'http' => 80,
            default => null,
        };
        if ($default === null) {
            return null;
        }
        $port = $parts['port'] ?? $default;

        return $scheme . '://' . strtolower($parts['host']) . ($port === $default ? '' : ':' . $port)
            . self::path($parts['path'] ?? '');
    }

    /** A path normalised: its encodings, then its dot segments (RFC 3986 §5.2.4); `/` when empty. */
    public static function path(string $path): string
    {
        $path = preg_replace_callback(
            '/%([0-9A-Fa-f]{2})/',
            static function (array $match): string {
                $char = chr((int) hexdec($match[1]));

                return ctype_alnum($char) || in_array($char, ['-', '.', '_', '~'], true)
                    ? $char
                    : '%' . strtoupper($match[1]);
            },
            $path,
        ) ?? $path;

        $output = [];
        $directory = false;
        foreach (explode('/', str_starts_with($path, '/') ? substr($path, 1) : $path) as $segment) {
            if ($segment === '.' || $segment === '..') {
                if ($segment === '..') {
                    array_pop($output);
                }
                $directory = true;
                continue;
            }
            $output[] = $segment;
            $directory = false;
        }

        return '/' . implode('/', $output) . ($directory && $output !== [] ? '/' : '');
    }
}
