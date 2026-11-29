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

/**
 * What a sign-in in progress remembers between the redirect to the issuer and the callback, sealed in an
 * {@see AttemptStore} under its `state` and taken once (clavia's `docs/design/sdks.md` §2 _Sign-in attempt_).
 *
 * Example:
 *
 * ```php
 * $attempt = SignInAttempt::begin($state, $nonce, $codeVerifier, ReturnTo::fromPath('/reports'));
 * $attempt = SignInAttempt::begin($state, $nonce, $codeVerifier, ReturnTo::root(), dpopKey: DpopKey::generate());
 * ```
 */
final readonly class SignInAttempt
{
    /**
     * @param string $codeVerifier PKCE's `code_verifier` (RFC 7636)
     * @param string|null $acrValues the `acr_values` asked for (RFC 9470), or null
     * @param int|null $maxAge the `max_age` asked for, in seconds (OpenID Connect Core §3.1.2.1), or null
     * @param DpopKey|null $dpopKey the DPoP key made for this sign-in, when DPoP is on (RFC 9449), or null: the
     *        pushed request and the code are bound to it, and the session keeps it
     */
    private function __construct(
        public string $state,
        public string $nonce,
        public string $codeVerifier,
        public ReturnTo $returnTo,
        public ?string $acrValues,
        public ?int $maxAge,
        public ?DpopKey $dpopKey,
    ) {
    }

    /** @throws InvalidArgumentException when a value is empty, or the max age negative */
    public static function begin(
        string $state,
        string $nonce,
        #[SensitiveParameter] string $codeVerifier,
        ReturnTo $returnTo,
        ?string $acrValues = null,
        ?int $maxAge = null,
        ?DpopKey $dpopKey = null,
    ): self {
        if ($state === '' || $nonce === '' || $codeVerifier === '' || $acrValues === '') {
            throw new InvalidArgumentException('A sign-in attempt has a state, a nonce and a code verifier.');
        }
        if ($maxAge !== null && $maxAge < 0) {
            throw new InvalidArgumentException('A max age is a number of seconds, 0 or more.');
        }

        return new self($state, $nonce, $codeVerifier, $returnTo, $acrValues, $maxAge, $dpopKey);
    }

    /** @return array<string, mixed> */
    public function __debugInfo(): array
    {
        return [
            'state' => $this->state,
            'nonce' => $this->nonce,
            'codeVerifier' => '[hidden]',
            'returnTo' => $this->returnTo,
            'acrValues' => $this->acrValues,
            'maxAge' => $this->maxAge,
            'dpopKey' => $this->dpopKey,
        ];
    }
}
