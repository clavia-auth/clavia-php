<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Management;

use Psr\Http\Message\StreamInterface;

/**
 * An answer of the Management API that is bytes, not JSON: a client's logo, a job's output. Its body is the PSR-7
 * stream it came in, to read as it is or copy elsewhere; its type is the one the API answered with.
 *
 * Example:
 *
 * ```php
 * $logo = $clavia->clients()->getLogo($clientId);
 * $response = $responses->createResponse()
 *     ->withHeader('Content-Type', $logo->contentType)             // 'image/png'
 *     ->withBody($logo->body);
 * ```
 */
final readonly class Binary
{
    private function __construct(public StreamInterface $body, public string $contentType)
    {
    }

    public static function of(StreamInterface $body, string $contentType): self
    {
        return new self($body, $contentType);
    }

    /** The whole body, as a string. */
    public function contents(): string
    {
        return (string) $this->body;
    }
}
