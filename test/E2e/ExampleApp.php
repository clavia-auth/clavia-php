<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\E2e;

use function implode;
use function sprintf;

/**
 * One process of the example application of examples/app, under PHP's built-in server as an application runs it,
 * with the settings its README lists: on 127.0.0.1 at \$port, as the application at \$appUrl. Two of them with the
 * same settings are two processes of one application, sharing its Redis.
 *
 * The built-in server answers several requests at once in as many workers (`PHP_CLI_SERVER_WORKERS`), as PHP-FPM
 * does. With \$frontPort, an https front ({@see https-front.php}) also listens there, on every interface, for the
 * back-channel logout URI.
 */
final class ExampleApp
{
    public const int WORKERS = 10;

    /** @var list<BuiltInServer> */
    private array $servers = [];

    /** Where this process is reached on this machine: `http://localhost:{port}`. */
    public readonly string $url;

    /** @param array<string, string> $settings the README's, over the stack's own */
    public function __construct(Stack $stack, string $appUrl, int $port, array $settings, ?int $frontPort = null)
    {
        $this->url = sprintf('http://localhost:%d', $port);
        $this->servers[] = new BuiltInServer('The example application', [
            '-S',
            sprintf('127.0.0.1:%d', $port),
            'examples/app/index.php',
        ], $settings + [
            'CLAVIA_ISSUER' => Stack::ISSUER,
            'CLAVIA_APP_URL' => $appUrl,
            // The application is reached over plain http on this machine: development.
            'CLAVIA_ENVIRONMENT' => 'development',
            'CLAVIA_EXAMPLE_CONNECT_TO' => sprintf('%s:%d', $stack->address, $stack->httpsPort),
            'CLAVIA_EXAMPLE_CA' => $stack->certificateAuthority,
            'CLAVIA_EXAMPLE_REDIS' => $stack->redis,
            'PHP_CLI_SERVER_WORKERS' => (string) self::WORKERS,
        ], $port);
        if ($frontPort !== null) {
            $this->servers[] = new BuiltInServer('The https front', ['test/E2e/https-front.php'], [
                'CLAVIA_FRONT_PORT' => (string) $frontPort,
                'CLAVIA_FRONT_BACKEND' => (string) $port,
                'CLAVIA_FRONT_CERT' => $stack->certificate(),
                'CLAVIA_FRONT_KEY' => $stack->certificateKey(),
            ], $frontPort);
        }
    }

    public function stop(): void
    {
        foreach ($this->servers as $server) {
            $server->stop();
        }
    }

    /** What the processes wrote, for a failure's message. */
    public function output(): string
    {
        $output = [];
        foreach ($this->servers as $server) {
            $output[] = $server->output();
        }

        return implode("\n", $output);
    }
}
