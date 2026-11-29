<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Application;

use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Override;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

use function str_starts_with;
use function strlen;
use function substr;

/**
 * The sign-in routes under the settings' `base` (`/auth` by default), a PSR-15 handler (clavia's
 * `docs/design/sdks.md` §6):
 *
 * - `GET {base}/sign-in?return_to=/path`: {@see Authentication::beginSignIn()};
 * - `GET {base}/callback`: {@see Authentication::completeSignIn()}, the redirect URI to register,
 *   `{appUrl}{base}/callback`;
 * - `POST {base}/sign-out`: {@see Authentication::signOut()}, from a form of the application's own pages. There is
 *   no `GET` sign-out: an image tag on any site could fire one (`405`);
 * - `POST {base}/backchannel-logout`: {@see Authentication::backChannelLogout()}, the back-channel logout URI to
 *   register, `{appUrl}{base}/backchannel-logout`.
 *
 * Any other path answers `404`, and another method on a route `405`, so an application can mount it on `{base}/*`
 * alone and leave everything else to its own routes.
 *
 * Example:
 *
 * ```php
 * $routes = new Routes($authentication);
 * $app->any('/auth/{route}', static fn (ServerRequestInterface $request) => $routes->handle($request));
 * ```
 */
final readonly class Routes implements RequestHandlerInterface
{
    /**
     * Each route under `base`, and the one method it answers.
     */
    private const array ROUTES = [
        'sign-in' => RequestMethodInterface::METHOD_GET,
        'callback' => RequestMethodInterface::METHOD_GET,
        'sign-out' => RequestMethodInterface::METHOD_POST,
        'backchannel-logout' => RequestMethodInterface::METHOD_POST,
    ];

    public function __construct(private Authentication $authentication)
    {
    }

    #[Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $base = $this->authentication->settings()->base . '/';
        $path = $request->getUri()->getPath();
        $route = str_starts_with($path, $base) ? substr($path, strlen($base)) : null;
        $method = $route === null ? null : (self::ROUTES[$route] ?? null);
        if ($method === null) {
            return $this->authentication->page(StatusCodeInterface::STATUS_NOT_FOUND, 'Not found.');
        }
        if ($request->getMethod() !== $method) {
            return $this->authentication->page(
                StatusCodeInterface::STATUS_METHOD_NOT_ALLOWED,
                'Method not allowed.',
                ['Allow' => $method],
            );
        }

        return match ($route) {
            'sign-in' => $this->authentication->beginSignIn($request),
            'sign-out' => $this->authentication->signOut($request),
            'backchannel-logout' => $this->authentication->backChannelLogout($request),
            default => $this->authentication->completeSignIn($request),
        };
    }
}
