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
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Http\Message\StreamInterface;
use Psr\Log\LoggerInterface;
use Psr\SimpleCache\CacheInterface;
use Psr\SimpleCache\InvalidArgumentException;
use SensitiveParameter;
use stdClass;

use function explode;
use function hash;
use function http_build_query;
use function is_array;
use function is_string;
use function json_decode;
use function preg_match;
use function str_ends_with;
use function strtolower;
use function trim;

use const JSON_THROW_ON_ERROR;
use const PHP_QUERY_RFC1738;

/**
 * Every call to the issuer goes through here: to a URL the issuer permits (https), with `GET` or a form `POST`,
 * following no redirect, and taking only a `200` with a JSON object (or, for a token revocation, a `200` alone:
 * {@see IssuerHttp::postFormForStatus()}). A failure is logged by endpoint, problem and
 * status, never by body, and raised as an {@see IssuerUnavailable}. Of a form `POST` answered `400` or `401`, the
 * OAuth 2.0 error answer (RFC 6749 §5.2), the `error` code alone is read, so a refused refresh token
 * (`invalid_grant`) can be told from an outage; never its `error_description`.
 *
 * It also holds what the issuer's caches share: the clock, and the PSR-16 cache with the SDK's keys in it.
 *
 * @internal
 * @psalm-internal Clavia\Sdk
 */
final readonly class IssuerHttp
{
    /** An OAuth 2.0 `error` code: RFC 6749 §5.2's characters, at most 64 of them. */
    private const string ERROR_CODE = '/^[\x20\x21\x23-\x5B\x5D-\x7E]{1,64}$/D';

    public function __construct(
        public Issuer $issuer,
        private ClientInterface $client,
        private RequestFactoryInterface $requests,
        private StreamFactoryInterface $streams,
        private CacheInterface $cache,
        private ClockInterface $clock,
        private LoggerInterface $logger,
    ) {
    }

    /**
     * The JSON object at $url, and the response it came in (for its headers). \$headers go with the request, as
     * userinfo's `Authorization` does; with \$dpop, a proof too ({@see IssuerHttp::exchange()}).
     *
     * @param array<string, string> $headers
     * @return array{array<string, mixed>, ResponseInterface}
     * @throws IssuerUnavailable
     */
    public function getJson(
        string $endpoint,
        string $url,
        #[SensitiveParameter] array $headers = [],
        ?DpopCall $dpop = null,
    ): array {
        $request = $this->requests->createRequest(RequestMethodInterface::METHOD_GET, $url);
        foreach ($headers as $name => $value) {
            $request = $request->withHeader($name, $value);
        }

        return $this->send($endpoint, $url, $request, StatusCodeInterface::STATUS_OK, false, $dpop);
    }

    /**
     * The JSON object a form posted to \$url answers with, and the response it came in. The form is encoded as
     * `application/x-www-form-urlencoded` (RFC 6749 Appendix B). The answer is taken with \$status alone: `200`,
     * or `201` for a pushed authorization request (RFC 9126 §2.2). With \$dpop, the request carries a proof
     * ({@see IssuerHttp::exchange()}).
     *
     * @param array<string, string> $form
     * @param array<string, string> $headers
     * @return array{array<string, mixed>, ResponseInterface}
     * @throws IssuerUnavailable
     */
    public function postForm(
        string $endpoint,
        string $url,
        #[SensitiveParameter] array $form,
        #[SensitiveParameter] array $headers = [],
        int $status = StatusCodeInterface::STATUS_OK,
        ?DpopCall $dpop = null,
    ): array {
        return $this->send($endpoint, $url, $this->form($url, $form, $headers), $status, true, $dpop);
    }

    /**
     * \$request sent to an API with the client every call to the issuer goes through, as it is: no URL rule, no
     * header added, nothing read. For {@see \Clavia\Sdk\Application\Authentication::send()}, which attaches the
     * token and its proof itself.
     *
     * @throws ClientExceptionInterface when nothing answers
     */
    public function sendToApi(RequestInterface $request): ResponseInterface
    {
        return $this->client->sendRequest($request);
    }

    /**
     * A form posted to \$url, taken when it is answered `200`, whatever its body: a token revocation's answer
     * (RFC 7009 §2.2), whose content the client ignores. Anything else fails as {@see IssuerHttp::postForm()} does.
     *
     * @param array<string, string> $form
     * @param array<string, string> $headers
     * @throws IssuerUnavailable
     */
    public function postFormForStatus(
        string $endpoint,
        string $url,
        #[SensitiveParameter] array $form,
        #[SensitiveParameter] array $headers = [],
    ): void {
        $this->exchange($endpoint, $url, $this->form($url, $form, $headers), StatusCodeInterface::STATUS_OK, true);
    }

    /**
     * @param array<string, string> $form
     * @param array<string, string> $headers
     */
    private function form(
        string $url,
        #[SensitiveParameter] array $form,
        #[SensitiveParameter] array $headers,
    ): RequestInterface {
        $request = $this->requests->createRequest(RequestMethodInterface::METHOD_POST, $url)
            ->withHeader('Content-Type', 'application/x-www-form-urlencoded')
            ->withBody($this->streams->createStream(http_build_query($form, '', '&', PHP_QUERY_RFC1738)));
        foreach ($headers as $name => $value) {
            $request = $request->withHeader($name, $value);
        }

        return $request;
    }

    /**
     * @return array{array<string, mixed>, ResponseInterface}
     * @throws IssuerUnavailable
     */
    private function send(
        string $endpoint,
        string $url,
        RequestInterface $request,
        int $expected = StatusCodeInterface::STATUS_OK,
        bool $oauth = false,
        ?DpopCall $dpop = null,
    ): array {
        $response = $this->exchange($endpoint, $url, $request, $expected, $oauth, $dpop);
        $status = $response->getStatusCode();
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

    /**
     * \$request sent to a URL the issuer permits, following no redirect, and its response when it is \$expected.
     *
     * With \$dpop, the request carries a fresh proof by its key (RFC 9449 §4.2), with the nonce its server last gave,
     * and every nonce a response gives is kept. When the server answers that it wants one (`use_dpop_nonce`: a `400`
     * error answer at the authorization server, §8; a `401` `DPoP` challenge at a resource, §9) and gives a nonce not
     * sent yet, the request is sent once more, with it; never a third time.
     *
     * @throws IssuerUnavailable
     */
    private function exchange(
        string $endpoint,
        string $url,
        RequestInterface $request,
        int $expected,
        bool $oauth,
        ?DpopCall $dpop = null,
    ): ResponseInterface {
        if (!$this->issuer->permits($url)) {
            throw $this->failed(new IssuerUnavailable($endpoint, IssuerProblem::InsecureUrl));
        }
        $request = $request->withHeader('Accept', 'application/json');
        $response = $this->deliver($endpoint, $url, $request, $dpop);
        if ($dpop !== null && $dpop->nonces->remember($url, $response) && self::asksForNonce($response, $oauth)) {
            $body = $request->getBody();
            if ($body->isSeekable()) {
                $body->rewind();
            }
            $response = $this->deliver($endpoint, $url, $request, $dpop);
            $dpop->nonces->remember($url, $response);
        }

        $status = $response->getStatusCode();
        if (
            $status >= StatusCodeInterface::STATUS_MULTIPLE_CHOICES
            && $status < StatusCodeInterface::STATUS_BAD_REQUEST
        ) {
            throw $this->failed(new IssuerUnavailable($endpoint, IssuerProblem::Redirected, $status));
        }
        if ($status !== $expected) {
            $code = $oauth
                && ($status === StatusCodeInterface::STATUS_BAD_REQUEST
                    || $status === StatusCodeInterface::STATUS_UNAUTHORIZED)
                ? self::errorCode($response)
                : null;

            throw $this->failed(
                new IssuerUnavailable($endpoint, IssuerProblem::UnexpectedStatus, $status, null, $code),
            );
        }

        return $response;
    }

    /**
     * \$request sent once, with a fresh proof when \$dpop is given, with the nonce \$url's server last gave.
     *
     * @throws IssuerUnavailable when nothing answers
     */
    private function deliver(
        string $endpoint,
        string $url,
        RequestInterface $request,
        ?DpopCall $dpop,
    ): ResponseInterface {
        if ($dpop !== null) {
            $request = $request->withHeader('DPoP', $dpop->key->proof(
                $request->getMethod(),
                $url,
                $this->now(),
                $dpop->accessToken,
                $dpop->nonces->for($url),
            ));
        }
        try {
            return $this->client->sendRequest($request);
        } catch (ClientExceptionInterface $cause) {
            throw $this->failed(new IssuerUnavailable($endpoint, IssuerProblem::Unreachable, null, $cause));
        }
    }

    /** Logs $error by endpoint, problem, status and `error` code, and hands it back to be thrown. */
    public function failed(IssuerUnavailable $error): IssuerUnavailable
    {
        $context = ['endpoint' => $error->endpoint, 'problem' => $error->problem->value, 'status' => $error->status];
        if ($error->errorCode !== null) {
            $context['code'] = $error->errorCode;
        }
        $this->logger->warning('The issuer\'s {endpoint} could not be used: {problem}.', $context);

        return $error;
    }

    /** The PSR-3 logger every failure at the issuer, and every refused sign-in, is logged to. */
    public function logger(): LoggerInterface
    {
        return $this->logger;
    }

    /** Now, as a Unix timestamp, from the PSR-20 clock. */
    public function now(): int
    {
        return $this->clock->now()->getTimestamp();
    }

    /**
     * A request to an API, made with the PSR-17 factory every call to the issuer is made with, for
     * {@see IssuerHttp::sendToApi()}: the Management API's ({@see ManagementHttp}).
     */
    public function createRequest(string $method, string $url): RequestInterface
    {
        return $this->requests->createRequest($method, $url);
    }

    /** A body for {@see IssuerHttp::createRequest()}'s request. */
    public function createStream(string $contents): StreamInterface
    {
        return $this->streams->createStream($contents);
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

    /** Removes what the cache holds under the SDK's $name for this issuer. */
    public function forget(string $name): void
    {
        try {
            $this->cache->delete($this->key($name));
        } catch (InvalidArgumentException) {
            // A cache that refuses the key kept nothing under it.
        }
    }

    /** `clavia.<sha-256 of the issuer>.<name>`: only characters PSR-16 requires every cache to take. */
    private function key(string $name): string
    {
        return 'clavia.' . hash('sha256', $this->issuer->url) . '.' . $name;
    }

    /** The `error` member of an OAuth 2.0 error answer (RFC 6749 §5.2), when it is one; nothing else is read. */
    private static function errorCode(ResponseInterface $response): ?string
    {
        if (!self::isJson($response->getHeaderLine('Content-Type'))) {
            return null;
        }
        try {
            /** @var mixed $json */
            $json = json_decode((string) $response->getBody(), true, 64, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return null;
        }
        /** @var mixed $code */
        $code = is_array($json) ? ($json['error'] ?? null) : null;

        return is_string($code) && preg_match(self::ERROR_CODE, $code) === 1 ? $code : null;
    }

    /** Whether \$response asks for a DPoP nonce: `use_dpop_nonce`, as an OAuth 2.0 error or a `DPoP` challenge. */
    private static function asksForNonce(ResponseInterface $response, bool $oauth): bool
    {
        $status = $response->getStatusCode();
        if (
            $oauth
            && ($status === StatusCodeInterface::STATUS_BAD_REQUEST
                || $status === StatusCodeInterface::STATUS_UNAUTHORIZED)
            && self::errorCode($response) === 'use_dpop_nonce'
        ) {
            return true;
        }

        return Challenges::asksForDpopNonce($response);
    }

    /** `application/json`, or any `+json` type such as `application/jwk-set+json` (RFC 7517 §8.5). */
    private static function isJson(string $contentType): bool
    {
        $type = strtolower(trim(explode(';', $contentType, 2)[0]));

        return $type === 'application/json' || ($type !== '' && str_ends_with($type, '+json'));
    }
}
