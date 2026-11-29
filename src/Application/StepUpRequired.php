<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Application;

use Clavia\Sdk\ClaviaError;
use Clavia\Sdk\ErrorKind;
use Fig\Http\Message\StatusCodeInterface;
use InvalidArgumentException;
use Override;
use Psr\Http\Message\ResponseInterface;
use RuntimeException;

use function http_build_query;
use function preg_match;
use function rtrim;
use function strlen;
use function strpos;
use function strspn;
use function strtolower;
use function substr;
use function trim;

use const PHP_QUERY_RFC3986;

/**
 * An API asked for a stronger sign-in (RFC 9470 §3, clavia's `docs/design/sdks.md` §2 _Step-up_, §5.5): the token
 * it was called with comes from a sign-in that fell short of the level it asks for, or is older than it allows.
 * Send the browser to {@see StepUpRequired::signInPath()}: the person signs in again at that level, the issuer adds
 * a factor to their session instead of asking for their password again, and the new session replaces the old one.
 *
 * {@see StepUpRequired::fromResponse()} reads one from an API's answer: a `401` whose `Bearer` or `DPoP` challenge
 * says `error="insufficient_user_authentication"`, with its `acr_values` and `max_age`.
 *
 * Example:
 *
 * ```php
 * $answer = $client->sendRequest($requests->createRequest('GET', 'https://reports.example.com/api/reports')
 *     ->withHeader('Authorization', 'Bearer ' . $authentication->accessToken($request)));
 * $stepUp = StepUpRequired::fromResponse($answer);
 * if ($stepUp !== null) {
 *     return $responses->createResponse(StatusCodeInterface::STATUS_SEE_OTHER)
 *         ->withHeader('Location', $stepUp->signInPath('/reports'));
 * }
 * ```
 */
final class StepUpRequired extends RuntimeException implements ClaviaError
{
    /** A token's characters (RFC 9110 §5.6.2). */
    private const string TOKEN = "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

    /**
     * @param string|null $acrValues the authentication context classes the API asks for, space-separated
     *        (`acr_values`), or null
     * @param int|null $maxAge how recent the sign-in must be, in seconds (`max_age`), or null
     */
    private function __construct(public readonly ?string $acrValues, public readonly ?int $maxAge)
    {
        parent::__construct('The API asks for a stronger sign-in.');
    }

    /**
     * A step-up asking for \$acrValues (space-separated), a sign-in at most \$maxAge seconds old, or both.
     *
     * @throws InvalidArgumentException when \$acrValues is empty or has a character no `acr` value has, or \$maxAge
     *         is negative
     */
    public static function of(?string $acrValues, ?int $maxAge = null): self
    {
        if ($acrValues !== null && preg_match('/^[\x21-\x7E]+(?: [\x21-\x7E]+)*$/D', $acrValues) !== 1) {
            throw new InvalidArgumentException('acr_values are space-separated values of printable characters.');
        }
        if ($maxAge !== null && $maxAge < 0) {
            throw new InvalidArgumentException('A max age is a number of seconds, 0 or more.');
        }

        return new self($acrValues, $maxAge);
    }

    /**
     * The step-up an API's answer asks for, or null: a `401` whose `Bearer` (or `DPoP`) challenge has
     * `error="insufficient_user_authentication"` (RFC 9470 §3), with its `acr_values` and `max_age`. Any other
     * answer, another error included, is null: an expired or revoked token is not a step-up.
     *
     * Example:
     *
     * ```php
     * $stepUp = StepUpRequired::fromResponse($answer);
     * if ($stepUp !== null) {
     *     throw $stepUp;   // a ClaviaError, for the page to send the person to $stepUp->signInPath(…)
     * }
     * ```
     */
    public static function fromResponse(ResponseInterface $response): ?self
    {
        if ($response->getStatusCode() !== StatusCodeInterface::STATUS_UNAUTHORIZED) {
            return null;
        }
        foreach ($response->getHeader('WWW-Authenticate') as $header) {
            foreach (self::challenges($header) as [$scheme, $params]) {
                $scheme = strtolower($scheme);
                if (
                    ($scheme !== 'bearer' && $scheme !== 'dpop')
                    || ($params['error'] ?? null) !== 'insufficient_user_authentication'
                ) {
                    continue;
                }
                $acrValues = trim($params['acr_values'] ?? '');
                $maxAge = $params['max_age'] ?? '';

                return new self(
                    $acrValues === '' ? null : $acrValues,
                    preg_match('/^\d{1,9}$/D', $maxAge) === 1 ? (int) $maxAge : null,
                );
            }
        }

        return null;
    }

    #[Override]
    public function kind(): ErrorKind
    {
        return ErrorKind::StepUpRequired;
    }

    /**
     * Where to send the browser: the sign-in route under \$base (the settings' `base`, `/auth` by default) with
     * `acr_values`, `max_age` and `return_to`, the page to come back to.
     */
    public function signInPath(string $returnTo, string $base = Settings::DEFAULT_BASE): string
    {
        $query = [];
        if ($this->acrValues !== null) {
            $query['acr_values'] = $this->acrValues;
        }
        if ($this->maxAge !== null) {
            $query['max_age'] = (string) $this->maxAge;
        }
        $query['return_to'] = $returnTo;

        return rtrim($base, '/') . '/sign-in?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986);
    }

    /**
     * The challenges of a `WWW-Authenticate` header (RFC 9110 §11.6.1): each scheme, and its auth-params by name in
     * lower case. A token68 (`Basic abc==`) is no parameter, and is stepped over.
     *
     * @return list<array{string, array<string, string>}>
     */
    private static function challenges(string $header): array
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
