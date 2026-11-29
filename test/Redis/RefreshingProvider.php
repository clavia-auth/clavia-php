<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Redis;

use Clavia\Sdk\Application\Authentication;
use Clavia\Sdk\Application\InMemoryAttemptStore;
use Clavia\Sdk\Application\SessionKeys;
use Clavia\Sdk\Application\Settings;
use Clavia\Sdk\Discovery;
use Clavia\Sdk\Issuer;
use Clavia\Sdk\Redis\RedisReplayCache;
use Clavia\Sdk\Redis\RedisSessionStore;
use Clavia\Sdk\Test\Unit\Application\FakeProvider;
use Clavia\Sdk\Test\Unit\Fake\ArrayCache;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Nyholm\Psr7\Factory\Psr17Factory;
use Override;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Redis;
use RuntimeException;

use function bin2hex;
use function hrtime;
use function json_encode;
use function parse_str;
use function random_bytes;
use function time;
use function usleep;

use const JSON_THROW_ON_ERROR;

/**
 * The issuer as each of several PHP processes sees it: the fake provider's discovery and keys, and a token endpoint
 * whose state is in Redis, shared by every process, as Clavia's is. A refresh token is spent on its use (`SET NX`),
 * one presented again is `invalid_grant`, and every refresh request is counted. A refresh stays in flight half a
 * second, so the processes that came at the same moment all read the session while it is.
 */
final readonly class RefreshingProvider implements ClientInterface
{
    public const string FIRST_REFRESH_TOKEN = 'rt_first';
    public const int IN_FLIGHT_US = 500_000;

    private FakeProvider $provider;

    private Psr17Factory $factory;

    public function __construct(private Redis $redis, private string $prefix)
    {
        $this->provider = new FakeProvider(time());
        $this->factory = new Psr17Factory();
    }

    /**
     * One request's access token, in a process of its own: it waits until all \$processes are ready, so they ask at
     * the same moment, then asks for the token of the session \$cookie names.
     */
    public static function accessToken(
        Redis $redis,
        string $prefix,
        string $sessionKey,
        string $cookie,
        int $processes,
    ): string {
        $factory = new Psr17Factory();
        $issuer = Issuer::fromUrl(FakeProvider::ISSUER);
        $authentication = new Authentication(
            Settings::of(
                $issuer,
                FakeProvider::CLIENT_ID,
                FakeProvider::CLIENT_SECRET,
                'https://app.example.test',
                SessionKeys::fromKeys([$sessionKey]),
            ),
            new Discovery($issuer, new self($redis, $prefix), $factory, $factory, new ArrayCache()),
            new RedisSessionStore($redis, $prefix),
            InMemoryAttemptStore::forDevelopment(),
            new RedisReplayCache($redis, $prefix),
            $factory,
            $factory,
        );
        $request = $factory
            ->createServerRequest(RequestMethodInterface::METHOD_GET, 'https://app.example.test/reports')
            ->withHeader('Cookie', $cookie);
        if ($authentication->session($request) === null) {
            throw new RuntimeException('The session does not open in this process.');
        }

        $redis->incr($prefix . 'ready');
        $until = hrtime(true) + 10_000_000_000;
        while ((int) $redis->get($prefix . 'ready') < $processes) {
            if (hrtime(true) > $until) {
                throw new RuntimeException('The other processes never came.');
            }
            usleep(1_000);
        }

        return (string) $authentication->accessToken($request);
    }

    #[Override]
    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        $token = $request->getMethod() === RequestMethodInterface::METHOD_POST
            && (string) $request->getUri() === FakeProvider::TOKEN;
        if (!$token) {
            return $this->provider->sendRequest($request);
        }
        parse_str((string) $request->getBody(), $form);
        $this->redis->incr($this->prefix . 'refreshes');
        usleep(self::IN_FLIGHT_US);
        $presented = (string) ($form['refresh_token'] ?? '');
        $known = $presented === self::FIRST_REFRESH_TOKEN
            || $this->redis->exists($this->prefix . 'issued:' . $presented) === 1;
        if (
            ($form['grant_type'] ?? null) !== 'refresh_token'
            || !$known
            || $this->redis->set($this->prefix . 'spent:' . $presented, '1', ['NX']) !== true
        ) {
            return $this->json(['error' => 'invalid_grant'], StatusCodeInterface::STATUS_BAD_REQUEST);
        }
        $refreshToken = 'rt_' . bin2hex(random_bytes(16));
        $this->redis->set($this->prefix . 'issued:' . $refreshToken, '1');

        return $this->json([
            'access_token' => 'at_' . bin2hex(random_bytes(16)),
            'token_type' => 'Bearer',
            'expires_in' => 300,
            'refresh_token' => $refreshToken,
        ], StatusCodeInterface::STATUS_OK);
    }

    /** @param array<string, mixed> $body */
    private function json(array $body, int $status): ResponseInterface
    {
        return $this->factory->createResponse($status)
            ->withHeader('Content-Type', 'application/json')
            ->withBody($this->factory->createStream(json_encode($body, JSON_THROW_ON_ERROR)));
    }
}
