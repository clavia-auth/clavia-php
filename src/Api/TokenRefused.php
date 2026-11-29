<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Api;

use Clavia\Sdk\ClaviaError;
use Clavia\Sdk\ErrorKind;
use Override;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamFactoryInterface;
use RuntimeException;
use Throwable;

use function implode;
use function json_encode;
use function sprintf;

use const JSON_THROW_ON_ERROR;

/**
 * An API refused a request's credentials (clavia's `docs/design/sdks.md` §5.6). {@see TokenRefused::response()} is
 * the answer to send: its status, its `WWW-Authenticate` challenge (`Bearer`, RFC 6750 §3, or `DPoP` with the `algs`
 * it accepts, RFC 9449 §7.1, or both; `error`, `scope`, `acr_values`, `max_age` and `resource_metadata` as they
 * apply, RFC 9470 §3 and RFC 9728 §5.1) and `Cache-Control: no-store`.
 * It never carries the token, and neither does its message.
 *
 * Example:
 *
 * ```php
 * try {
 *     $token = $verifier->verify($request, Requirements::scopes('read:reports'));
 * } catch (TokenRefused $refused) {
 *     return $refused->response($responseFactory, $streamFactory);
 * }
 * ```
 */
final class TokenRefused extends RuntimeException implements ClaviaError
{
    /**
     * @param ChallengeScheme $scheme the scheme to challenge with
     * @param string $resourceMetadata where the API's metadata is (RFC 9728 §3)
     * @param list<string> $scopes for `insufficient_scope`: the scopes the route requires
     * @param list<string> $acrValues for `insufficient_user_authentication`: the `acr` values the route accepts
     * @param int|null $maxAge for `insufficient_user_authentication`: how recent the sign-in must be, in seconds
     * @param list<string> $algs the DPoP proof algorithms accepted, for a `DPoP` challenge
     */
    public function __construct(
        public readonly TokenRefusal $reason,
        public readonly ChallengeScheme $scheme,
        public readonly string $resourceMetadata,
        public readonly array $scopes = [],
        public readonly array $acrValues = [],
        public readonly ?int $maxAge = null,
        public readonly array $algs = [],
        ?Throwable $previous = null,
    ) {
        parent::__construct(sprintf('The request\'s credentials were refused: %s.', $reason->value), 0, $previous);
    }

    #[Override]
    public function kind(): ErrorKind
    {
        return ErrorKind::TokenRefused;
    }

    /** The answer's status. */
    public function status(): int
    {
        return $this->reason->status();
    }

    /** The `WWW-Authenticate` header of the answer, or null when the issuer was the one that failed. */
    public function challenge(): ?string
    {
        if ($this->reason === TokenRefusal::Unavailable) {
            return null;
        }

        return match ($this->scheme) {
            ChallengeScheme::Bearer => $this->challengeFor('Bearer'),
            ChallengeScheme::DPoP => $this->challengeFor('DPoP'),
            ChallengeScheme::Both => $this->challengeFor('Bearer') . ', ' . $this->challengeFor('DPoP'),
        };
    }

    private function challengeFor(string $scheme): string
    {
        $params = [];
        $error = $this->reason->error();
        if ($error !== null) {
            $params[] = sprintf('error="%s"', $error);
        }
        if ($this->reason === TokenRefusal::InsufficientScope && $this->scopes !== []) {
            $params[] = sprintf('scope="%s"', implode(' ', $this->scopes));
        }
        if ($this->reason === TokenRefusal::InsufficientUserAuthentication) {
            if ($this->acrValues !== []) {
                $params[] = sprintf('acr_values="%s"', implode(' ', $this->acrValues));
            }
            if ($this->maxAge !== null) {
                $params[] = sprintf('max_age=%d', $this->maxAge);
            }
        }
        if ($scheme === 'DPoP' && $this->algs !== []) {
            $params[] = sprintf('algs="%s"', implode(' ', $this->algs));
        }
        $params[] = sprintf('resource_metadata="%s"', $this->resourceMetadata);

        return $scheme . ' ' . implode(', ', $params);
    }

    /** The answer to send: no body for missing credentials or an outage, `{"error": …}` otherwise. */
    public function response(ResponseFactoryInterface $responses, StreamFactoryInterface $streams): ResponseInterface
    {
        $response = $responses->createResponse($this->status())->withHeader('Cache-Control', 'no-store');
        $challenge = $this->challenge();
        if ($challenge !== null) {
            $response = $response->withHeader('WWW-Authenticate', $challenge);
        }
        $error = $this->reason->error();
        if ($error === null) {
            return $response;
        }

        return $response
            ->withHeader('Content-Type', 'application/json')
            ->withBody($streams->createStream(json_encode(['error' => $error], JSON_THROW_ON_ERROR)));
    }
}
