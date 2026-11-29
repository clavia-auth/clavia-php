<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\E2e;

use function sprintf;

/**
 * The example API of examples/api, run as its own process under PHP's built-in server, as an application runs it:
 * on 127.0.0.1, at a free port, with the settings its README lists.
 */
final class ExampleApi
{
    private readonly BuiltInServer $server;

    public readonly string $url;

    /** @param array<string, string> $settings */
    public function __construct(Stack $stack, string $audience, array $settings = [])
    {
        $port = BuiltInServer::freePort();
        $this->url = sprintf('http://127.0.0.1:%d', $port);
        $this->server = new BuiltInServer('The example API', [
            '-S',
            sprintf('127.0.0.1:%d', $port),
            'examples/api/index.php',
        ], $settings + [
            'CLAVIA_ISSUER' => Stack::ISSUER,
            'CLAVIA_API_AUDIENCE' => $audience,
            'CLAVIA_API_URL' => $this->url,
            // The API is reached over plain http on this machine: development.
            'CLAVIA_ENVIRONMENT' => 'development',
            'CLAVIA_EXAMPLE_CONNECT_TO' => sprintf('%s:%d', $stack->address, $stack->httpsPort),
            'CLAVIA_EXAMPLE_CA' => $stack->certificateAuthority,
            'CLAVIA_EXAMPLE_REDIS' => $stack->redis,
        ], $port);
    }

    public function stop(): void
    {
        $this->server->stop();
    }

    /** What the server wrote, for a failure's message. */
    public function output(): string
    {
        return $this->server->output();
    }
}
