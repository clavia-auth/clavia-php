<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\E2e;

use RuntimeException;

use function dirname;
use function fclose;
use function file_get_contents;
use function fsockopen;
use function getenv;
use function is_resource;
use function proc_get_status;
use function proc_open;
use function proc_terminate;
use function sprintf;
use function stream_socket_get_name;
use function stream_socket_server;
use function strrpos;
use function substr;
use function sys_get_temp_dir;
use function tempnam;
use function usleep;

use const PHP_BINARY;

/**
 * The example API of examples/api, run as its own process under PHP's built-in server, as an application runs it:
 * on 127.0.0.1, at a free port, with the settings its README lists.
 */
final class ExampleApi
{
    /** @var resource */
    private $process;

    /** Where the server writes: a file, since PHP's built-in server logs every request and a full pipe stalls it. */
    private readonly string $log;

    public readonly string $url;

    /** @param array<string, string> $settings */
    public function __construct(Stack $stack, string $audience, array $settings = [])
    {
        $port = self::freePort();
        $this->url = sprintf('http://127.0.0.1:%d', $port);
        $environment = $settings + [
            'CLAVIA_ISSUER' => Stack::ISSUER,
            'CLAVIA_API_AUDIENCE' => $audience,
            'CLAVIA_API_URL' => $this->url,
            // The API is reached over plain http on this machine: development.
            'CLAVIA_ENVIRONMENT' => 'development',
            'CLAVIA_EXAMPLE_CONNECT_TO' => sprintf('%s:%d', $stack->address, $stack->httpsPort),
            'CLAVIA_EXAMPLE_CA' => $stack->certificateAuthority,
            'CLAVIA_EXAMPLE_REDIS' => $stack->redis,
            'PATH' => (string) getenv('PATH'),
        ];
        $root = dirname(__DIR__, 2);
        $this->log = (string) tempnam(sys_get_temp_dir(), 'clavia-example-api-');
        $process = proc_open(
            [PHP_BINARY, '-S', sprintf('127.0.0.1:%d', $port), $root . '/examples/api/index.php'],
            [0 => ['file', '/dev/null', 'r'], 1 => ['file', $this->log, 'a'], 2 => ['file', $this->log, 'a']],
            $pipes,
            $root,
            $environment,
        );
        if (!is_resource($process)) {
            throw new RuntimeException('The example API could not be started.');
        }
        $this->process = $process;
        $this->waitUntilListening($port);
    }

    public function stop(): void
    {
        proc_terminate($this->process);
    }

    /** What the server wrote, for a failure's message. */
    public function output(): string
    {
        return (string) file_get_contents($this->log);
    }

    private function waitUntilListening(int $port): void
    {
        for ($attempt = 0; $attempt < 100; ++$attempt) {
            $socket = @fsockopen('127.0.0.1', $port, $code, $message, 0.1);
            if (is_resource($socket)) {
                fclose($socket);

                return;
            }
            if (!proc_get_status($this->process)['running']) {
                throw new RuntimeException('The example API stopped: ' . $this->output());
            }
            usleep(50_000);
        }
        throw new RuntimeException('The example API is not listening on port ' . $port . '.');
    }

    private static function freePort(): int
    {
        $server = stream_socket_server('tcp://127.0.0.1:0');
        if ($server === false) {
            throw new RuntimeException('No free port.');
        }
        $name = (string) stream_socket_get_name($server, false);
        fclose($server);

        return (int) substr($name, (int) strrpos($name, ':') + 1);
    }
}
