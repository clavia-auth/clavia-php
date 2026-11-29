<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\E2e;

use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use GuzzleHttp\Client;
use GuzzleHttp\Cookie\CookieJar;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use RuntimeException;

use function in_array;
use function ltrim;
use function parse_url;
use function preg_match;
use function preg_replace;
use function sprintf;
use function str_starts_with;

use const CURLOPT_CONNECT_TO;
use const PHP_URL_HOST;

/**
 * An HTTP client for the stack, as a browser without JavaScript: the stack's names reached at its address (no
 * /etc/hosts entry), its own CA the only one trusted, cookies kept, redirects followed only when asked, and never
 * anywhere but the stack's own hosts and the applications it is given (`http://localhost:{port}`). As clavia's own
 * `Browser.php`.
 */
final class Browser
{
    private readonly Client $client;
    private readonly CookieJar $cookies;
    private ?ResponseInterface $last = null;
    private string $lastUrl = '';

    /** @param list<string> $applications the origins of the applications on this machine it may go to */
    public function __construct(private readonly Stack $stack, private readonly array $applications = [])
    {
        $connectTo = [];
        foreach (['auth', 'management'] as $host) {
            $connectTo[] = sprintf('%s.%s:443:%s:%d', $host, Stack::DOMAIN, $stack->address, $stack->httpsPort);
        }
        $this->client = new Client([
            'allow_redirects' => false,
            'http_errors' => false,
            'cookies' => $this->cookies = new CookieJar(),
            'verify' => $stack->certificateAuthority,
            'timeout' => 20,
            'curl' => [CURLOPT_CONNECT_TO => $connectTo],
        ]);
    }

    /** @param array<string, mixed> $options Guzzle's */
    public function request(string $method, string $url, array $options = []): ResponseInterface
    {
        $host = (string) parse_url($url, PHP_URL_HOST);
        $hosts = ['auth.' . Stack::DOMAIN, 'management.' . Stack::DOMAIN];
        $onTheStack = str_starts_with($url, 'https://') && in_array($host, $hosts, true);
        if (!$onTheStack && !$this->isApplication($url)) {
            throw new RuntimeException(sprintf('%s is not on the stack.', $url));
        }
        $this->lastUrl = $url;

        return $this->last = $this->client->request($method, $url, $options);
    }

    /** The value of the cookie \$name the browser keeps for \$url's host, or null: Clavia has cookies of its own. */
    public function cookie(string $name, string $url): ?string
    {
        $host = (string) parse_url($url, PHP_URL_HOST);
        foreach ($this->cookies as $cookie) {
            if ($cookie->getName() === $name && $cookie->matchesDomain($host)) {
                return $cookie->getValue();
            }
        }

        return null;
    }

    public function last(): ResponseInterface
    {
        return $this->last ?? throw new LogicException('No request has been made.');
    }

    /**
     * Follow redirects until a response is not one, or its target satisfies \$stop (and is not requested).
     *
     * @param callable(string): bool $stop
     */
    public function follow(callable $stop, int $limit = 10): ResponseInterface
    {
        $response = $this->last();
        for ($hops = 0; $hops < $limit && self::isRedirect($response); ++$hops) {
            $target = $this->location();
            if ($stop($target)) {
                break;
            }
            $response = $this->request(RequestMethodInterface::METHOD_GET, $target);
        }

        return $response;
    }

    /** The `Location` of the last response, as an absolute URL. */
    public function location(): string
    {
        $location = $this->last()->getHeaderLine('Location');
        if (preg_match('#^https?://#', $location) === 1) {
            return $location;
        }

        return (string) preg_replace('#^(https?://[^/]+).*$#', '$1', $this->lastUrl) . '/' . ltrim($location, '/');
    }

    private function isApplication(string $url): bool
    {
        foreach ($this->applications as $origin) {
            if ($url === $origin || str_starts_with($url, $origin . '/') || str_starts_with($url, $origin . '?')) {
                return true;
            }
        }

        return false;
    }

    private static function isRedirect(ResponseInterface $response): bool
    {
        $status = $response->getStatusCode();

        return $status >= StatusCodeInterface::STATUS_MULTIPLE_CHOICES
            && $status < StatusCodeInterface::STATUS_BAD_REQUEST
            && $response->hasHeader('Location');
    }
}
