<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Internal;

use Clavia\Sdk\IssuerUnavailable;
use Clavia\Sdk\Management\Binary;
use Clavia\Sdk\Management\ClientCredentials;
use Clavia\Sdk\Management\ManagementError;
use Fig\Http\Message\StatusCodeInterface;
use InvalidArgumentException;
use JsonException;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamInterface;

use function implode;
use function is_array;
use function is_bool;
use function is_float;
use function is_int;
use function json_decode;
use function json_encode;
use function parse_url;
use function preg_replace_callback;
use function rawurlencode;
use function rtrim;
use function str_ends_with;
use function strlen;
use function strtolower;
use function substr;
use function trim;

use const JSON_PRESERVE_ZERO_FRACTION;
use const JSON_THROW_ON_ERROR;
use const JSON_UNESCAPED_SLASHES;
use const JSON_UNESCAPED_UNICODE;
use const PHP_URL_PATH;
use const PHP_URL_QUERY;

/**
 * What the generated operations of {@see \Clavia\Sdk\Management\ManagementClient} call: one request to the
 * Management API, with the client's own token, and its answer read as the document says (JSON, nothing, or bytes).
 *
 * - The base URL is held to the issuer's rule ({@see \Clavia\Sdk\Issuer::permits()}: https, or plain http to this
 *   machine in development; no credentials, no fragment), with no query, ending with `/api/v1`.
 * - A path parameter is percent-encoded into its one segment, and refused when it would name no one resource:
 *   empty, or a dot-segment (`.`, `..`) that URL resolution removes (RFC 3986 §5.2.4), so that
 *   `endSession($userId, '..')` cannot reach `DELETE …/sessions` and end every session. Nothing is sent then.
 * - No redirect is followed: a `3xx` is a {@see ManagementError}, like any status but `2xx`.
 * - A `401` whose challenge says the token was refused (`invalid_token`), or names no error, takes a new token and is
 *   sent again, once; one asking for a stronger sign-in (RFC 9470 §3) is not, nor anything else.
 * - A failure is logged by operation, status and code, never by body.
 *
 * @internal
 * @psalm-internal Clavia\Sdk
 */
final readonly class ManagementHttp
{
    /** The path every operation's starts with, which the base URL ends with. */
    public const string API_PATH = '/api/v1';

    /** The scheme, host, port and any path before {@see ManagementHttp::API_PATH}. */
    private string $root;

    private IssuerHttp $http;

    /** @throws InvalidArgumentException when \$baseUrl is not the Management API's URL, https */
    public function __construct(string $baseUrl, private ClientCredentials $credentials)
    {
        $this->http = $credentials->http();
        $path = rtrim((string) parse_url($baseUrl, PHP_URL_PATH), '/');
        if (
            !$this->http->issuer->permits($baseUrl)
            || parse_url($baseUrl, PHP_URL_QUERY) !== null
            || str_ends_with($baseUrl, '?')
            || !str_ends_with($path, self::API_PATH)
        ) {
            // The URL itself stays out of the message: a refused one may carry credentials.
            throw new InvalidArgumentException(
                'The base URL is the Management API\'s, ending with /api/v1: https (plain http only to localhost, '
                . 'in development), with no query, fragment or credentials.',
            );
        }
        $trimmed = rtrim($baseUrl, '/');
        $this->root = substr($trimmed, 0, strlen($trimmed) - strlen(self::API_PATH));
    }

    /**
     * A call answered with JSON: the value it decodes to.
     *
     * @param array<string, string> $parameters the path parameters, by name
     * @param array<string, scalar|null> $query
     * @param array<array-key, mixed>|null $body a JSON object
     * @return array<array-key, mixed>
     * @throws ManagementError
     * @throws IssuerUnavailable
     * @throws InvalidArgumentException
     */
    public function json(
        string $operation,
        string $method,
        string $path,
        array $parameters = [],
        array $query = [],
        ?array $body = null,
        StreamInterface|string|null $bytes = null,
        ?string $contentType = null,
    ): array {
        $response = $this->send($operation, $method, $path, $parameters, $query, $body, $bytes, $contentType, []);
        try {
            /** @var mixed $json */
            $json = json_decode((string) $response->getBody(), true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $cause) {
            throw $this->failed(
                $operation,
                ManagementError::unreachable('The Management API answered no JSON', $cause),
            );
        }
        if (!is_array($json)) {
            throw $this->failed($operation, ManagementError::unreachable('The Management API answered no JSON'));
        }

        return $json;
    }

    /**
     * A call answered with no body (`204`, or a `202` that says nothing).
     *
     * @param array<string, string> $parameters
     * @param array<string, scalar|null> $query
     * @param array<array-key, mixed>|null $body
     * @throws ManagementError
     * @throws IssuerUnavailable
     * @throws InvalidArgumentException
     */
    public function empty(
        string $operation,
        string $method,
        string $path,
        array $parameters = [],
        array $query = [],
        ?array $body = null,
        StreamInterface|string|null $bytes = null,
        ?string $contentType = null,
    ): void {
        $this->send($operation, $method, $path, $parameters, $query, $body, $bytes, $contentType, []);
    }

    /**
     * A call answered with bytes in one of \$accept's types.
     *
     * @param array<string, string> $parameters
     * @param array<string, scalar|null> $query
     * @param list<string> $accept
     * @throws ManagementError
     * @throws IssuerUnavailable
     * @throws InvalidArgumentException
     */
    public function binary(
        string $operation,
        string $method,
        string $path,
        array $parameters = [],
        array $query = [],
        array $accept = [],
    ): Binary {
        $response = $this->send($operation, $method, $path, $parameters, $query, null, null, null, $accept);

        return Binary::of($response->getBody(), $response->getHeaderLine('Content-Type'));
    }

    /**
     * @param array<string, string> $parameters
     * @param array<string, scalar|null> $query
     * @param array<array-key, mixed>|null $body
     * @param list<string> $accept
     * @throws ManagementError
     * @throws IssuerUnavailable
     * @throws InvalidArgumentException
     */
    private function send(
        string $operation,
        string $method,
        string $path,
        array $parameters,
        array $query,
        ?array $body,
        StreamInterface|string|null $bytes,
        ?string $contentType,
        array $accept,
    ): ResponseInterface {
        // Everything refused is refused before a token is asked for, or anything sent.
        $url = $this->root . self::path($path, $parameters) . self::query($query);
        $json = null;
        if ($body !== null) {
            try {
                // An empty array is the empty object `{}`: every JSON body the document describes is an object.
                $json = $body === [] ? '{}' : json_encode(
                    $body,
                    JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION,
                );
            } catch (JsonException $cause) {
                throw new InvalidArgumentException('The body cannot be written as JSON.', 0, $cause);
            }
        }
        $build = function (string $token) use ($method, $url, $json, $bytes, $contentType, $accept): RequestInterface {
            $request = $this->http->createRequest($method, $url)
                ->withHeader('Authorization', 'Bearer ' . $token)
                ->withHeader('Accept', $accept === [] ? 'application/json' : implode(', ', $accept));
            if ($json !== null) {
                $request = $request->withHeader('Content-Type', 'application/json')
                    ->withBody($this->http->createStream($json));
            } elseif ($bytes !== null) {
                $request = $request->withHeader('Content-Type', $contentType ?? 'application/octet-stream')
                    ->withBody($bytes instanceof StreamInterface ? $bytes : $this->http->createStream($bytes));
            }

            return $request;
        };

        $token = $this->credentials->token();
        $response = $this->deliver($operation, $build($token));
        if (
            $response->getStatusCode() === StatusCodeInterface::STATUS_UNAUTHORIZED
            && self::renewable($response)
            && self::resendable($bytes)
        ) {
            $this->credentials->forget($token);
            $response = $this->deliver($operation, $build($this->credentials->token()));
        }

        $status = $response->getStatusCode();
        if ($status < StatusCodeInterface::STATUS_OK || $status >= StatusCodeInterface::STATUS_MULTIPLE_CHOICES) {
            throw $this->failed($operation, ManagementError::fromResponse($response, $this->http->now()));
        }

        return $response;
    }

    /** @throws ManagementError when nothing answers */
    private function deliver(string $operation, RequestInterface $request): ResponseInterface
    {
        try {
            return $this->http->sendToApi($request);
        } catch (ClientExceptionInterface $cause) {
            throw $this->failed(
                $operation,
                ManagementError::unreachable('The Management API could not be reached', $cause),
            );
        }
    }

    /** Logs \$error by operation, kind, status and code, and hands it back to be thrown. */
    private function failed(string $operation, ManagementError $error): ManagementError
    {
        $context = ['operation' => $operation, 'kind' => $error->kind()->value, 'status' => $error->status];
        if ($error->errorCode !== null) {
            $context['code'] = $error->errorCode;
        }
        $this->http->logger()->warning('The Management API refused {operation}: {status}.', $context);

        return $error;
    }

    /**
     * The path with each `{name}` replaced by its parameter, percent-encoded.
     *
     * @param array<string, string> $parameters
     * @throws InvalidArgumentException when a parameter would name no one resource, or is missing
     */
    private static function path(string $path, array $parameters): string
    {
        return (string) preg_replace_callback(
            '/\{([^}]+)\}/',
            static function (array $match) use ($parameters): string {
                $value = $parameters[$match[1]] ?? null;
                if ($value === null || $value === '' || $value === '.' || $value === '..') {
                    throw new InvalidArgumentException(
                        'A path parameter names one resource: not empty, not "." or "..".',
                    );
                }

                return rawurlencode($value);
            },
            $path,
        );
    }

    /**
     * `?name=value&…` (RFC 3986), in the order given; a null value is left out, a boolean is `true` or `false`.
     *
     * @param array<string, scalar|null> $query
     */
    private static function query(array $query): string
    {
        $pairs = [];
        foreach ($query as $name => $value) {
            if ($value === null) {
                continue;
            }
            $text = match (true) {
                is_bool($value) => $value ? 'true' : 'false',
                is_int($value), is_float($value) => json_encode(
                    $value,
                    JSON_THROW_ON_ERROR | JSON_PRESERVE_ZERO_FRACTION,
                ),
                default => $value,
            };
            $pairs[] = rawurlencode($name) . '=' . rawurlencode($text);
        }

        return $pairs === [] ? '' : '?' . implode('&', $pairs);
    }

    /**
     * Whether a new token may cure \$response, a `401`: the token was refused (`invalid_token`), or the challenge names
     * no error. One that asks for a stronger sign-in (`insufficient_user_authentication`) is not: a machine token
     * never gets one.
     */
    private static function renewable(ResponseInterface $response): bool
    {
        $errors = [];
        foreach ($response->getHeader('WWW-Authenticate') as $header) {
            foreach (Challenges::parse($header) as [, $params]) {
                if (isset($params['error'])) {
                    $errors[] = strtolower(trim($params['error']));
                }
            }
        }
        if ($errors === []) {
            return true;
        }
        foreach ($errors as $error) {
            if ($error !== 'invalid_token') {
                return false;
            }
        }

        return true;
    }

    /** Whether the body can be sent again: none, a string, or a stream that can be rewound (and is). */
    private static function resendable(StreamInterface|string|null $bytes): bool
    {
        if (!$bytes instanceof StreamInterface) {
            return true;
        }
        if (!$bytes->isSeekable()) {
            return false;
        }
        $bytes->rewind();

        return true;
    }
}
