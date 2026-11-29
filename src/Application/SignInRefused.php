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
use Override;
use RuntimeException;
use Throwable;

use function preg_match;

/**
 * A sign-in that did not complete, with its {@see SignInRefusal}. It never carries the issuer's
 * `error_description`: a provider's words never reach a page, a log line or a message (clavia's
 * `docs/design/sdks.md` §2, _Errors_, §7). The OAuth 2.0 `error` code the issuer sent, when it sent one, is in
 * `$errorCode`, for the logs; the default page says nothing more than "Sign-in failed."
 *
 * Example:
 *
 * ```php
 * $authentication = new Authentication($settings, $discovery, $sessions, $attempts, $replays, $responses, $streams,
 *     signInFailed: static fn (SignInRefused $refused): ResponseInterface => $responses
 *         ->createResponse($refused->status())
 *         ->withBody($streams->createStream(
 *             $refused->reason === SignInRefusal::AccessDenied ? 'You declined to sign in.' : 'Sign-in failed.',
 *         )),
 * );
 * ```
 */
final class SignInRefused extends RuntimeException implements ClaviaError
{
    private const string ERROR_CODE = '/^[\x20\x21\x23-\x5B\x5D-\x7E]{1,64}$/D';

    private const array MESSAGES = [
        'unknown_attempt' => 'The sign-in attempt is unknown, spent, or belongs to another browser.',
        'access_denied' => 'The sign-in was refused.',
        'provider_error' => 'The issuer answered with an error, or with something that did not check out.',
        'unreachable' => 'The issuer could not be reached.',
    ];

    /**
     * The `error` code the issuer sent (`server_error`), when it is one by RFC 6749 §4.1.2.1's characters and at
     * most 64 of them: it comes through the browser's address bar. Never the issuer's description.
     */
    public readonly ?string $errorCode;

    public function __construct(
        public readonly SignInRefusal $reason,
        ?string $errorCode = null,
        ?Throwable $previous = null,
    ) {
        parent::__construct(self::MESSAGES[$reason->value], 0, $previous);
        $this->errorCode = $errorCode !== null && preg_match(self::ERROR_CODE, $errorCode) === 1 ? $errorCode : null;
    }

    #[Override]
    public function kind(): ErrorKind
    {
        return ErrorKind::SignInRefused;
    }

    /** The status a page about this refusal answers with: `400`, `403`, `502` or `503`. */
    public function status(): int
    {
        return $this->reason->status();
    }
}
