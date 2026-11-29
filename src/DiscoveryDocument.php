<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk;

use function is_string;
use function str_ends_with;

/**
 * The issuer's discovery document (OpenID Connect Discovery §3), as read: its `issuer`, equal to the configured
 * one, its `jwks_uri`, and every other member as the issuer gave it. Every endpoint it names (`jwks_uri` and
 * every `*_endpoint`) is a URL the issuer permits, https: the SDK calls nothing else.
 *
 * Example:
 *
 * ```php
 * $document = $discovery->document();
 * $document->jwksUri;                                  // 'https://auth.example.com/.well-known/jwks.json'
 * $document->endpoint('introspection_endpoint');     // a URL, or null when the issuer names none
 * $document->metadata['scopes_supported'] ?? [];
 * ```
 */
final readonly class DiscoveryDocument
{
    /** @param array<string, mixed> $metadata */
    private function __construct(public string $issuer, public string $jwksUri, public array $metadata)
    {
    }

    /**
     * @param array<string, mixed> $metadata the document's members
     * @throws IssuerUnavailable when the document names another issuer (§4.3), has no `jwks_uri`, or names an
     *         endpoint that is not a URL the issuer permits
     */
    public static function fromMetadata(Issuer $issuer, array $metadata): self
    {
        $name = $metadata['issuer'] ?? null;
        if (!is_string($name)) {
            throw new IssuerUnavailable(IssuerUnavailable::DISCOVERY, IssuerProblem::Malformed);
        }
        if ($name !== $issuer->url) {
            throw new IssuerUnavailable(IssuerUnavailable::DISCOVERY, IssuerProblem::IssuerMismatch);
        }
        foreach ($metadata as $member => $value) {
            if ($member !== 'jwks_uri' && !str_ends_with($member, '_endpoint')) {
                continue;
            }
            if (!is_string($value) || !$issuer->permits($value)) {
                throw new IssuerUnavailable(IssuerUnavailable::DISCOVERY, IssuerProblem::Malformed);
            }
        }
        $jwksUri = $metadata['jwks_uri'] ?? null;
        if (!is_string($jwksUri)) {
            throw new IssuerUnavailable(IssuerUnavailable::DISCOVERY, IssuerProblem::Malformed);
        }

        return new self($name, $jwksUri, $metadata);
    }

    /** The endpoint the member $name names (`token_endpoint`, `introspection_endpoint`…), or null. */
    public function endpoint(string $name): ?string
    {
        /** @var mixed $url */
        $url = $this->metadata[$name] ?? null;

        return is_string($url) && ($name === 'jwks_uri' || str_ends_with($name, '_endpoint')) ? $url : null;
    }
}
