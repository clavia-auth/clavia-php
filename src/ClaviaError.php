<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk;

use Throwable;

/**
 * Every error the SDK raises on purpose: a closed set, each member naming its kind, so an application handles
 * each one and a `match` over {@see ErrorKind} is exhaustive (clavia's `docs/design/sdks.md` §2, _Errors_).
 *
 * The SDK's own classes are the only implementations: an application catches this interface, it does not
 * implement it. No message carries a token, a secret, a code, a proof or a provider's own words.
 *
 * Example:
 *
 * ```php
 * try {
 *     $token = $verifier->verify($request, Requirements::scopes('read:reports'));
 * } catch (ClaviaError $error) {
 *     $logger->notice('Clavia refused: {kind}', ['kind' => $error->kind()->value]);
 *     return match ($error->kind()) {
 *         ErrorKind::IssuerUnavailable => $responses->createResponse(StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE),
 *         ErrorKind::TokenRefused => $error instanceof TokenRefused
 *             ? $error->response($responses, $streams)
 *             : throw $error,
 *         ErrorKind::SignInRefused => $responses->createResponse($error instanceof SignInRefused
 *             ? $error->status()
 *             : StatusCodeInterface::STATUS_BAD_GATEWAY),
 *         ErrorKind::StepUpRequired => $error instanceof StepUpRequired
 *             ? $responses->createResponse(StatusCodeInterface::STATUS_SEE_OTHER)
 *                 ->withHeader('Location', $error->signInPath('/reports'))
 *             : throw $error,
 *         ErrorKind::ManagementError => $responses->createResponse(StatusCodeInterface::STATUS_BAD_GATEWAY),
 *     };
 * }
 * ```
 */
interface ClaviaError extends Throwable
{
    public function kind(): ErrorKind;
}
