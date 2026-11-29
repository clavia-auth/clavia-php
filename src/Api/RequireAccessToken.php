<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Api;

use Override;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * A PSR-15 middleware that lets a request through only with an access token good for this API and for the route's
 * {@see Requirements}, checked by the {@see Verifier}. The token is added to the request as the attribute named
 * `AccessToken::class`; a refusal is answered with its own response ({@see TokenRefused::response()}), and the
 * handler is never called.
 *
 * One middleware per set of requirements, all sharing one verifier.
 *
 * Example:
 *
 * ```php
 * $readReports = new RequireAccessToken($verifier, Requirements::scopes('read:reports'), $psr17, $psr17);
 * $app->get('/reports', $reportsHandler)->middleware($readReports);
 *
 * // in the handler
 * $token = $request->getAttribute(AccessToken::class);
 * ```
 */
final readonly class RequireAccessToken implements MiddlewareInterface
{
    private Requirements $requirements;

    public function __construct(
        private Verifier $verifier,
        ?Requirements $requirements,
        private ResponseFactoryInterface $responses,
        private StreamFactoryInterface $streams,
    ) {
        $this->requirements = $requirements ?? Requirements::none();
    }

    #[Override]
    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        try {
            $token = $this->verifier->verify($request, $this->requirements);
        } catch (TokenRefused $refused) {
            return $refused->response($this->responses, $this->streams);
        }

        return $handler->handle($request->withAttribute(AccessToken::class, $token));
    }
}
