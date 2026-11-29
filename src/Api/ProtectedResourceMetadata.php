<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Api;

use Clavia\Sdk\Internal\DpopProof;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use InvalidArgumentException;
use Override;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Http\Server\RequestHandlerInterface;

use function in_array;
use function json_encode;
use function preg_match;

use const JSON_THROW_ON_ERROR;
use const JSON_UNESCAPED_SLASHES;

/**
 * A PSR-15 handler for the API's metadata (RFC 9728 §3), to route at the path of {@see Verifier::metadataUrl()}
 * (`/.well-known/oauth-protected-resource`, before the resource's path): the resource, the issuer that serves its
 * tokens, the scopes it knows, the `Authorization` header as the only way to send a token, and the algorithms its
 * DPoP proofs may use. A client reads it
 * from the `resource_metadata` of a challenge (§5.1) to find where to get a token.
 *
 * Example:
 *
 * ```php
 * $metadata = new ProtectedResourceMetadata($verifier, ['read:reports', 'export:reports'], $psr17, $psr17);
 * $app->get('/.well-known/oauth-protected-resource', $metadata);
 * ```
 */
final readonly class ProtectedResourceMetadata implements RequestHandlerInterface
{
    private string $document;

    /**
     * @param list<string> $scopesSupported the scopes the API knows (`scopes_supported`); none to leave them out
     * @throws InvalidArgumentException when a scope is not an RFC 6749 §3.3 `scope-token`
     */
    public function __construct(
        Verifier $verifier,
        array $scopesSupported,
        private ResponseFactoryInterface $responses,
        private StreamFactoryInterface $streams,
    ) {
        foreach ($scopesSupported as $scope) {
            if (preg_match('/^[\x21\x23-\x5B\x5D-\x7E]+$/D', $scope) !== 1) {
                throw new InvalidArgumentException('A scope is printable ASCII, with no space, quote or backslash.');
            }
        }
        $document = [
            'resource' => $verifier->resource(),
            // An issuer identifier, compared exactly by the client (RFC 8414 §3.3): kept as configured.
            'authorization_servers' => [$verifier->issuer()],
        ];
        if ($scopesSupported !== []) {
            $document['scopes_supported'] = $scopesSupported;
        }
        $document['bearer_methods_supported'] = ['header'];
        $document['dpop_signing_alg_values_supported'] = DpopProof::ALGORITHMS;
        $this->document = json_encode($document, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    }

    #[Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $method = $request->getMethod();
        if (!in_array($method, [RequestMethodInterface::METHOD_GET, RequestMethodInterface::METHOD_HEAD], true)) {
            return $this->responses->createResponse(StatusCodeInterface::STATUS_METHOD_NOT_ALLOWED)
                ->withHeader('Allow', 'GET, HEAD');
        }

        $body = $method === RequestMethodInterface::METHOD_HEAD ? '' : $this->document;

        return $this->responses->createResponse(StatusCodeInterface::STATUS_OK)
            ->withHeader('Content-Type', 'application/json')
            ->withHeader('Cache-Control', 'public, max-age=3600')
            ->withBody($this->streams->createStream($body));
    }
}
