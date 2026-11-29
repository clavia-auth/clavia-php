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
use function file_get_contents;
use function filter_var;
use function getcwd;
use function getenv;
use function is_string;
use function preg_match;
use function realpath;
use function sprintf;

use const FILTER_VALIDATE_INT;
use const FILTER_VALIDATE_IP;

/**
 * Where Clavia's end-to-end stack is (clavia's `test/e2e`, started by its `up.sh`), and how to reach it: the settings
 * test/E2e/README.md lists, as clavia's own `Stack.php` reads them.
 */
final readonly class Stack
{
    public const string DOMAIN = 'clavia.test';
    public const string ISSUER = 'https://auth.' . self::DOMAIN;

    private function __construct(
        public string $work,
        public string $address,
        public int $httpsPort,
        public string $certificateAuthority,
        public string $seedFile,
        public string $redis,
    ) {
    }

    public static function fromEnvironment(): self
    {
        $work = self::setting('CLAVIA_E2E_WORK', (string) getcwd() . '/clavia/test/e2e/.work');
        $address = self::setting('CLAVIA_E2E_ADDRESS', '127.0.0.1');
        if (filter_var($address, FILTER_VALIDATE_IP) === false) {
            throw new RuntimeException(sprintf('CLAVIA_E2E_ADDRESS is %s, not an IP address.', $address));
        }
        $port = filter_var(
            self::setting('CLAVIA_E2E_HTTPS_PORT', '443'),
            FILTER_VALIDATE_INT,
            ['options' => ['min_range' => 1, 'max_range' => 65535]],
        );
        if ($port === false) {
            throw new RuntimeException('CLAVIA_E2E_HTTPS_PORT is not a port.');
        }
        $redis = self::setting('CLAVIA_TEST_REDIS', '');
        if ($redis === '') {
            // Under PHP's built-in server each request runs afresh: replays are seen only through a shared cache.
            throw new RuntimeException('CLAVIA_TEST_REDIS names the Redis the example API remembers proofs in.');
        }

        return new self(
            self::existing($work),
            $address,
            $port,
            self::existing(self::setting('CLAVIA_E2E_CA', $work . '/rootCA.pem')),
            self::existing(self::setting('CLAVIA_E2E_SEED', $work . '/seed.txt')),
            $redis,
        );
    }

    public function authUrl(string $path = ''): string
    {
        return self::ISSUER . $path;
    }

    public function managementUrl(string $path = ''): string
    {
        return 'https://management.' . self::DOMAIN . $path;
    }

    /** The Management API's identifier, which is also where it is served. */
    public function managementAudience(): string
    {
        return $this->managementUrl('/api/v1/');
    }

    /** The stack's certificate, for `*.clavia.test`, made by `up.sh`: what this machine's https front serves. */
    public function certificate(): string
    {
        return self::existing($this->work . '/certs/' . self::DOMAIN . '.pem');
    }

    /** The key of {@see Stack::certificate()}. */
    public function certificateKey(): string
    {
        return self::existing($this->work . '/certs/' . self::DOMAIN . '-key.pem');
    }

    /** The stack's compose file, to run Clavia's shell in its `php` container. */
    public function composeFile(): string
    {
        return dirname($this->work) . '/compose.yaml';
    }

    /**
     * The machine client `seed-dev` printed (`curl -u 'id:secret' …`): the one holding every management scope.
     *
     * @return array{string, string}
     */
    public function machineClient(): array
    {
        $seed = (string) file_get_contents($this->seedFile);
        if (preg_match("/-u '([A-Za-z0-9._~-]+):([A-Za-z0-9._~-]+)'/", $seed, $match) !== 1) {
            throw new RuntimeException(
                sprintf('No machine client in %s: run clavia\'s test/e2e/up.sh.', $this->seedFile),
            );
        }

        return [$match[1], $match[2]];
    }

    private static function setting(string $name, string $default): string
    {
        $value = getenv($name);

        return is_string($value) && $value !== '' ? $value : $default;
    }

    private static function existing(string $path): string
    {
        $real = realpath($path);
        if ($real === false) {
            throw new RuntimeException(sprintf('%s does not exist: run clavia\'s test/e2e/up.sh.', $path));
        }

        return $real;
    }
}
