<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Redis;

use PHPUnit\Framework\Assert;
use Redis;
use RuntimeException;

use function dirname;
use function explode;
use function fclose;
use function getenv;
use function is_resource;
use function is_string;
use function proc_close;
use function proc_open;
use function stream_get_contents;
use function var_export;

use const PHP_BINARY;

/**
 * The Redis the suite tests against, at `CLAVIA_TEST_REDIS` (`host:port`), and other PHP processes on it: what
 * contends for a lock, or races for an attempt, is another process, as in production.
 */
final class Connection
{
    public static function redis(): Redis
    {
        [$host, $port] = self::address();
        $redis = new Redis();
        $redis->connect($host, $port, 2.0);

        return $redis;
    }

    /**
     * Starts a PHP process running \$code, with the autoloader loaded and `$redis` connected; its output is read by
     * {@see Connection::finish()}.
     *
     * @return array{resource, array<array-key, resource>}
     */
    public static function start(string $code): array
    {
        [$host, $port] = self::address();
        $prelude = 'require ' . var_export(dirname(__DIR__, 2) . '/vendor/autoload.php', true) . ';'
            . '$redis = new Redis(); $redis->connect(' . var_export($host, true) . ', ' . $port . ', 2.0);';
        $process = proc_open([PHP_BINARY, '-r', $prelude . $code], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        if (!is_resource($process)) {
            throw new RuntimeException('A PHP process could not be started.');
        }

        return [$process, $pipes];
    }

    /**
     * What the process wrote, once it has ended; its errors fail the test.
     *
     * @param array{resource, array<array-key, resource>} $started
     */
    public static function finish(array $started): string
    {
        [$process, $pipes] = $started;
        $output = (string) stream_get_contents($pipes[1]);
        $errors = (string) stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        proc_close($process);
        Assert::assertSame('', $errors, 'A PHP process failed.');

        return $output;
    }

    /** @return array{string, int} */
    private static function address(): array
    {
        $address = getenv('CLAVIA_TEST_REDIS');
        if (!is_string($address) || $address === '') {
            Assert::fail('CLAVIA_TEST_REDIS names the Redis to test against (host:port).');
        }
        [$host, $port] = explode(':', $address, 2) + [1 => '6379'];

        return [$host, (int) $port];
    }
}
