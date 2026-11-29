<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit\Fake;

use Fig\Http\Message\StatusCodeInterface;
use Nyholm\Psr7\Factory\Psr17Factory;
use Override;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use RuntimeException;

use function array_shift;
use function array_values;
use function count;
use function json_encode;

use const JSON_THROW_ON_ERROR;
use const JSON_UNESCAPED_SLASHES;

/**
 * A PSR-18 client that answers from a script: each URL its own answers, in turn, the last one repeated. A URL with
 * no answer is a network failure. Every request is recorded.
 */
final class FakeHttpClient implements ClientInterface
{
    /** @var list<RequestInterface> */
    public array $requests = [];

    /** @var array<string, list<ResponseInterface|ClientExceptionInterface>> */
    private array $answers = [];

    private readonly Psr17Factory $factory;

    public function __construct()
    {
        $this->factory = new Psr17Factory();
    }

    public function answer(string $url, ResponseInterface|ClientExceptionInterface ...$answers): self
    {
        $this->answers[$url] = array_values($answers);

        return $this;
    }

    /**
     * @param array<array-key, mixed> $body
     * @param array<string, string> $headers
     */
    public function json(
        array $body,
        array $headers = [],
        int $status = StatusCodeInterface::STATUS_OK,
    ): ResponseInterface {
        $headers += ['Content-Type' => 'application/json'];

        return $this->raw(json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), $headers, $status);
    }

    /** @param array<string, string> $headers */
    public function raw(
        string $body,
        array $headers = [],
        int $status = StatusCodeInterface::STATUS_OK,
    ): ResponseInterface {
        $response = $this->factory->createResponse($status)->withBody($this->factory->createStream($body));
        foreach ($headers as $name => $value) {
            $response = $response->withHeader($name, $value);
        }

        return $response;
    }

    public function failure(): ClientExceptionInterface
    {
        return new class ('The network is down.') extends RuntimeException implements ClientExceptionInterface {
        };
    }

    /** How many requests went to $url. */
    public function sent(string $url): int
    {
        $sent = 0;
        foreach ($this->requests as $request) {
            if ((string) $request->getUri() === $url) {
                ++$sent;
            }
        }

        return $sent;
    }

    #[Override]
    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        $this->requests[] = $request;
        $url = (string) $request->getUri();
        $answers = $this->answers[$url] ?? [];
        if ($answers === []) {
            throw $this->failure();
        }
        if (count($answers) > 1) {
            array_shift($this->answers[$url]);
        }
        $answer = $answers[0];
        if ($answer instanceof ClientExceptionInterface) {
            throw $answer;
        }

        return $answer;
    }
}
