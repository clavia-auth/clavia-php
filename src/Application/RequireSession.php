<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Application;

use Fig\Http\Message\StatusCodeInterface;
use InvalidArgumentException;
use Override;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

use function rawurlencode;

/**
 * A PSR-15 middleware for the pages that need a person (clavia's `docs/design/sdks.md` §6): with a session, the
 * request goes on with its {@see CurrentSession} as the attribute {@see RequireSession::ATTRIBUTE}; without one,
 * the browser is sent to sign in, `303` to `{appUrl}{base}/sign-in?return_to=…`, and comes back to the page it
 * asked for. A path that is not local (`//evil.example`, which a browser reads as another host) is not returned to:
 * the person lands on `/` instead.
 *
 * Example:
 *
 * ```php
 * $app->pipe(new RequireSession($authentication, $responses));
 *
 * // in a handler behind it
 * $session = $request->getAttribute(RequireSession::ATTRIBUTE);   // a CurrentSession
 * ```
 */
final readonly class RequireSession implements MiddlewareInterface
{
    /** The request attribute the {@see CurrentSession} is under. */
    public const string ATTRIBUTE = CurrentSession::class;

    public function __construct(
        private Authentication $authentication,
        private ResponseFactoryInterface $responses,
    ) {
    }

    #[Override]
    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $session = $this->authentication->session($request);
        if ($session !== null) {
            return $handler->handle($request->withAttribute(self::ATTRIBUTE, $session));
        }

        $settings = $this->authentication->settings();
        $uri = $request->getUri();
        $query = $uri->getQuery();
        try {
            $returnTo = ReturnTo::fromPath($uri->getPath() . ($query === '' ? '' : '?' . $query));
        } catch (InvalidArgumentException) {
            $returnTo = ReturnTo::root();
        }

        return $this->responses->createResponse(StatusCodeInterface::STATUS_SEE_OTHER)
            ->withHeader(
                'Location',
                $settings->appUrl . $settings->base . '/sign-in?return_to=' . rawurlencode($returnTo->path),
            )
            ->withHeader('Cache-Control', 'no-store');
    }
}
