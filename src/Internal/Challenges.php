<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Internal;

use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseInterface;

use function strlen;
use function strpos;
use function strspn;
use function strtolower;
use function substr;

/**
 * The challenges of a `WWW-Authenticate` header (RFC 9110 §11.6.1), as an API or the issuer's userinfo answers a
 * refused token: what a step-up ({@see \Clavia\Sdk\Application\StepUpRequired}) and a DPoP nonce asked for are read
 * from.
 *
 * @internal
 * @psalm-internal Clavia\Sdk
 */
final class Challenges
{
    /** A token's characters (RFC 9110 §5.6.2). */
    private const string TOKEN = "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

    /**
     * Whether \$response is a resource server's `401` asking for a DPoP nonce: a `DPoP` challenge with
     * `error="use_dpop_nonce"` (RFC 9449 §9).
     */
    public static function asksForDpopNonce(ResponseInterface $response): bool
    {
        if ($response->getStatusCode() !== StatusCodeInterface::STATUS_UNAUTHORIZED) {
            return false;
        }
        foreach ($response->getHeader('WWW-Authenticate') as $header) {
            foreach (self::parse($header) as [$scheme, $params]) {
                if (strtolower($scheme) === 'dpop' && ($params['error'] ?? null) === 'use_dpop_nonce') {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Each challenge of \$header: its scheme, and its auth-params by name in lower case. A token68 (`Basic abc==`) is
     * no parameter, and is stepped over.
     *
     * @return list<array{string, array<string, string>}>
     */
    public static function parse(string $header): array
    {
        $found = [];
        $at = 0;
        $length = strlen($header);
        while ($at < $length) {
            $at += strspn($header, " \t,", $at);
            $scheme = self::token($header, $at);
            if ($scheme === '') {
                break;
            }
            $params = [];
            while (true) {
                $at += strspn($header, " \t", $at);
                $start = $at;
                $name = self::token($header, $at);
                $at += strspn($header, " \t", $at);
                if ($name === '' || ($header[$at] ?? '') !== '=') {
                    // A new challenge's scheme, or a token68: this challenge has no more parameters.
                    $at = $start;
                    break;
                }
                ++$at;
                $at += strspn($header, " \t", $at);
                $quoted = ($header[$at] ?? '') === '"';
                $value = $quoted ? self::quoted($header, $at) : self::token($header, $at);
                if (!$quoted && $value === '') {
                    // `abc==`: no value is empty, so this is a token68's padding, not a parameter.
                    $at = $start;
                    break;
                }
                $params[strtolower($name)] = $value;
                $at += strspn($header, " \t", $at);
                if (($header[$at] ?? '') !== ',') {
                    break;
                }
                ++$at;
            }
            if ($params === []) {
                $at += strspn($header, " \t", $at);
                $comma = strpos($header, ',', $at);
                $at = $comma === false ? $length : $comma;
            }
            $found[] = [$scheme, $params];
        }

        return $found;
    }

    /** The token at \$at, which moves past it; empty when there is none. */
    private static function token(string $header, int &$at): string
    {
        $span = strspn($header, self::TOKEN, $at);
        $token = substr($header, $at, $span);
        $at += $span;

        return $token;
    }

    /** The quoted string at \$at, unescaped (RFC 9110 §5.6.4); \$at moves past its closing quote. */
    private static function quoted(string $header, int &$at): string
    {
        $value = '';
        $length = strlen($header);
        ++$at;
        while ($at < $length && $header[$at] !== '"') {
            if ($header[$at] === '\\') {
                ++$at;
            }
            $value .= $header[$at] ?? '';
            ++$at;
        }
        // Past the closing quote; an unterminated string ends with the header.
        $at = $at < $length ? $at + 1 : $length;

        return $value;
    }
}
