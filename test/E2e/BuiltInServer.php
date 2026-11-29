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
 * A PHP process of this repository's, run as an application runs it, listening on a port of this machine: an example
 * under PHP's built-in server, or the https front of {@see ExampleApp}. Ready once it listens.
 */
final class BuiltInServer
{
    /** @var resource */
    private $process;

    /** Where the process writes: a file, since PHP's built-in server logs every request and a full pipe stalls it. */
    private readonly string $log;

    /**
     * @param list<string> $arguments PHP's, after the binary, with paths relative to this repository
     * @param array<string, string> $environment
     */
    public function __construct(private readonly string $what, array $arguments, array $environment, int $port)
    {
        $root = dirname(__DIR__, 2);
        $this->log = (string) tempnam(sys_get_temp_dir(), 'clavia-example-');
        $process = proc_open(
            [PHP_BINARY, ...$arguments],
            [0 => ['file', '/dev/null', 'r'], 1 => ['file', $this->log, 'a'], 2 => ['file', $this->log, 'a']],
            $pipes,
            $root,
            $environment + ['PATH' => (string) getenv('PATH')],
        );
        if (!is_resource($process)) {
            throw new RuntimeException(sprintf('%s could not be started.', $this->what));
        }
        $this->process = $process;
        $this->waitUntilListening($port);
    }

    /** A port nothing listens on. */
    public static function freePort(): int
    {
        $server = stream_socket_server('tcp://0.0.0.0:0');
        if ($server === false) {
            throw new RuntimeException('No free port.');
        }
        $name = (string) stream_socket_get_name($server, false);
        fclose($server);

        return (int) substr($name, (int) strrpos($name, ':') + 1);
    }

    public function stop(): void
    {
        proc_terminate($this->process);
    }

    /** What the process wrote, for a failure's message. */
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
                throw new RuntimeException(sprintf('%s stopped: %s', $this->what, $this->output()));
            }
            usleep(50_000);
        }
        throw new RuntimeException(sprintf('%s is not listening on port %d.', $this->what, $port));
    }
}
