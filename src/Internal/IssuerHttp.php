<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Internal;

use Clavia\Sdk\Issuer;
use Clavia\Sdk\IssuerProblem;
use Clavia\Sdk\IssuerUnavailable;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use JsonException;
use Psr\Clock\ClockInterface;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Log\LoggerInterface;
use Psr\SimpleCache\CacheInterface;
use Psr\SimpleCache\InvalidArgumentException;
use stdClass;

use function explode;
use function hash;
use function is_array;
use function json_decode;
use function str_ends_with;
use function strtolower;
use function trim;

use const JSON_THROW_ON_ERROR;

/**
 * Every call to the issuer goes through here: to a URL the issuer permits (https), with `GET`, following no
 * redirect, and taking only a `200` with a JSON object. A failure is logged by endpoint, problem and status,
 * never by body, and raised as an {@see IssuerUnavailable}.
 *
 * It also holds what the issuer's caches share: the clock, and the PSR-16 cache with the SDK's keys in it.
 *
 * @internal
 * @psalm-internal Clavia\Sdk
 */
final readonly class IssuerHttp
{
    public function __construct(
        public Issuer $issuer,
        private ClientInterface $client,
        private RequestFactoryInterface $requests,
        private CacheInterface $cache,
        private ClockInterface $clock,
        private LoggerInterface $logger,
    ) {
    }

    /**
     * The JSON object at $url, and the response it came in (for its headers).
     *
     * @return array{array<string, mixed>, ResponseInterface}
     * @throws IssuerUnavailable
     */
    public function getJson(string $endpoint, string $url): array
    {
        if (!$this->issuer->permits($url)) {
            throw $this->failed(new IssuerUnavailable($endpoint, IssuerProblem::InsecureUrl));
        }
        $request = $this->requests->createRequest(RequestMethodInterface::METHOD_GET, $url)
            ->withHeader('Accept', 'application/json');
        try {
            $response = $this->client->sendRequest($request);
        } catch (ClientExceptionInterface $cause) {
            throw $this->failed(new IssuerUnavailable($endpoint, IssuerProblem::Unreachable, null, $cause));
        }

        $status = $response->getStatusCode();
        if (
            $status >= StatusCodeInterface::STATUS_MULTIPLE_CHOICES
            && $status < StatusCodeInterface::STATUS_BAD_REQUEST
        ) {
            throw $this->failed(new IssuerUnavailable($endpoint, IssuerProblem::Redirected, $status));
        }
        if ($status !== StatusCodeInterface::STATUS_OK) {
            throw $this->failed(new IssuerUnavailable($endpoint, IssuerProblem::UnexpectedStatus, $status));
        }
        if (!self::isJson($response->getHeaderLine('Content-Type'))) {
            throw $this->failed(new IssuerUnavailable($endpoint, IssuerProblem::NotJson, $status));
        }

        $body = (string) $response->getBody();
        try {
            // Decoded twice: once as objects, to tell `{}` from `[]`, once as arrays to read.
            $object = json_decode($body, false, 64, JSON_THROW_ON_ERROR);
            /** @var mixed $json */
            $json = json_decode($body, true, 64, JSON_THROW_ON_ERROR);
        } catch (JsonException $cause) {
            throw $this->failed(new IssuerUnavailable($endpoint, IssuerProblem::NotJson, $status, $cause));
        }
        if (!$object instanceof stdClass || !is_array($json)) {
            throw $this->failed(new IssuerUnavailable($endpoint, IssuerProblem::NotJson, $status));
        }

        /** @var array<string, mixed> $json an object's members, keyed by name */
        return [$json, $response];
    }

    /** Logs $error by endpoint, problem and status, and hands it back to be thrown. */
    public function failed(IssuerUnavailable $error): IssuerUnavailable
    {
        $this->logger->warning('The issuer\'s {endpoint} could not be used: {problem}.', [
            'endpoint' => $error->endpoint,
            'problem' => $error->problem->value,
            'status' => $error->status,
        ]);

        return $error;
    }

    /** Now, as a Unix timestamp, from the PSR-20 clock. */
    public function now(): int
    {
        return $this->clock->now()->getTimestamp();
    }

    /** What the cache holds under the SDK's $name for this issuer, or null; a broken cache is a miss. */
    public function cached(string $name): mixed
    {
        try {
            return $this->cache->get($this->key($name));
        } catch (InvalidArgumentException) {
            return null;
        }
    }

    /** @param array<string, mixed> $value */
    public function cache(string $name, array $value, int $seconds): void
    {
        try {
            $this->cache->set($this->key($name), $value, $seconds);
        } catch (InvalidArgumentException) {
            // A cache that refuses the key is one that keeps nothing.
        }
    }

    /** `clavia.<sha-256 of the issuer>.<name>`: only characters PSR-16 requires every cache to take. */
    private function key(string $name): string
    {
        return 'clavia.' . hash('sha256', $this->issuer->url) . '.' . $name;
    }

    /** `application/json`, or any `+json` type such as `application/jwk-set+json` (RFC 7517 §8.5). */
    private static function isJson(string $contentType): bool
    {
        $type = strtolower(trim(explode(';', $contentType, 2)[0]));

        return $type === 'application/json' || ($type !== '' && str_ends_with($type, '+json'));
    }
}
