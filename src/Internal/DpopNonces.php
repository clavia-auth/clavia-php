<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Internal;

use Psr\Http\Message\ResponseInterface;

use function array_key_first;
use function count;
use function is_array;
use function parse_url;
use function preg_match;
use function strtolower;

/**
 * The DPoP nonces servers asked for (`DPoP-Nonce`, RFC 9449 §8 and §9), by origin, as `oauth4webapi`'s DPoP handle
 * keeps them for `@clavia-auth/core`: a nonce given once is sent in every proof to that origin from then on, until
 * the server gives another. Kept for as long as the {@see \Clavia\Sdk\Application\Authentication} lives: in a
 * process that serves one request, a server that wants a nonce asks again in the next one, and is answered.
 *
 * @internal
 * @psalm-internal Clavia\Sdk
 */
final class DpopNonces
{
    /** Origins kept; the oldest goes first. */
    private const int MOST = 100;

    /** A nonce's characters: `NQCHAR` (RFC 9449 §8.1), at most 512 of them. */
    private const string NONCE = '/^[\x21\x23-\x5B\x5D-\x7E]{1,512}$/D';

    /** @var array<string, string> */
    private array $byOrigin = [];

    /** The nonce to put in a proof for \$url, or null when its server asked for none. */
    public function for(string $url): ?string
    {
        $origin = self::origin($url);

        return $origin === null ? null : ($this->byOrigin[$origin] ?? null);
    }

    /** Keeps the nonce \$response gives, if any, for \$url's origin; whether it gave a new one. */
    public function remember(string $url, ResponseInterface $response): bool
    {
        $nonce = $response->getHeaderLine('DPoP-Nonce');
        $origin = self::origin($url);
        if ($origin === null || preg_match(self::NONCE, $nonce) !== 1) {
            return false;
        }
        $known = $this->byOrigin[$origin] ?? null;
        unset($this->byOrigin[$origin]);
        $oldest = array_key_first($this->byOrigin);
        if ($oldest !== null && count($this->byOrigin) >= self::MOST) {
            unset($this->byOrigin[$oldest]);
        }
        $this->byOrigin[$origin] = $nonce;

        return $known !== $nonce;
    }

    private static function origin(string $url): ?string
    {
        $parts = parse_url($url);
        if (!is_array($parts) || !isset($parts['scheme'], $parts['host'])) {
            return null;
        }

        return strtolower($parts['scheme']) . '://' . strtolower($parts['host'])
            . (isset($parts['port']) ? ':' . $parts['port'] : '');
    }
}
