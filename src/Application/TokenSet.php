<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Application;

use InvalidArgumentException;
use SensitiveParameter;

use function array_is_list;
use function is_string;

/**
 * What the issuer gave for a session: kept on the server, sealed in the store, never sent to the browser (clavia's
 * `docs/design/sdks.md` §2 _Tokens and the browser_). No `var_dump()` or `print_r()` shows a token.
 *
 * Example:
 *
 * ```php
 * $tokens = TokenSet::issued($accessToken, $now + $expiresIn, $refreshToken, $idToken, ['openid', 'profile']);
 * $tokens->accessTokenExpiresAt;   // seconds since the epoch
 * ```
 */
final readonly class TokenSet
{
    /** @param list<string> $scopes */
    private function __construct(
        public string $accessToken,
        public int $accessTokenExpiresAt,
        public ?string $refreshToken,
        public string $idToken,
        public array $scopes,
    ) {
    }

    /**
     * @param int $accessTokenExpiresAt when the access token expires, in seconds since the epoch
     * @param string|null $refreshToken null when the issuer gave none: the session then ends with its access token
     * @param string $idToken kept for RP-initiated logout's `id_token_hint`
     * @param array<array-key, mixed> $scopes the scopes the access token carries: a list of strings
     * @throws InvalidArgumentException when a token is empty, or a scope is not a string
     */
    public static function issued(
        #[SensitiveParameter] string $accessToken,
        int $accessTokenExpiresAt,
        #[SensitiveParameter] ?string $refreshToken,
        #[SensitiveParameter] string $idToken,
        array $scopes,
    ): self {
        if ($accessToken === '' || $idToken === '' || $refreshToken === '') {
            throw new InvalidArgumentException('A token set holds an access token and an ID token, none empty.');
        }
        $list = [];
        /** @var mixed $scope */
        foreach ($scopes as $scope) {
            if (!is_string($scope)) {
                throw new InvalidArgumentException('The scopes are a list of strings.');
            }
            $list[] = $scope;
        }
        if (!array_is_list($scopes)) {
            throw new InvalidArgumentException('The scopes are a list of strings.');
        }

        return new self($accessToken, $accessTokenExpiresAt, $refreshToken, $idToken, $list);
    }

    /** @return array<string, mixed> */
    public function __debugInfo(): array
    {
        return [
            'accessToken' => '[hidden]',
            'accessTokenExpiresAt' => $this->accessTokenExpiresAt,
            'refreshToken' => $this->refreshToken === null ? null : '[hidden]',
            'idToken' => '[hidden]',
            'scopes' => $this->scopes,
        ];
    }
}
