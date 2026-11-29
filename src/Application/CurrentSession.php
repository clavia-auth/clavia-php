<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Application;

/**
 * What {@see Authentication::session()} tells about the person signed in (clavia's `docs/design/sdks.md` §5.2): the
 * person, the scopes their session's access token carries, and the application's own `data`, as `onSignedIn` gave
 * it. Never a token: those stay on the server, and {@see Authentication::accessToken()} is what hands one out, to
 * call an API with.
 *
 * Example:
 *
 * ```php
 * $session = $authentication->session($request);
 * if ($session === null) {
 *     return $responses->createResponse(StatusCodeInterface::STATUS_SEE_OTHER)
 *         ->withHeader('Location', '/auth/sign-in?return_to=/reports');
 * }
 * $greeting = 'Hello, ' . ($session->person->name ?? $session->person->sub);
 * $canExport = in_array('reports:export', $session->scopes, true);
 * ```
 */
final readonly class CurrentSession
{
    /** @param list<string> $scopes */
    private function __construct(
        public Person $person,
        public array $scopes,
        public mixed $data,
    ) {
    }

    /** What \$session tells, without its tokens. */
    public static function of(Session $session): self
    {
        return new self($session->person, $session->tokens->scopes, $session->data);
    }
}
