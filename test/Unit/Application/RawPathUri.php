<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit\Application;

use Override;
use Psr\Http\Message\UriInterface;

/**
 * A URI that gives its path as it was sent, as some PSR-7 implementations do: `//evil.example` stays that, where
 * Nyholm's would make it `/evil.example`. What a middleware reads from a request it must check itself.
 */
final readonly class RawPathUri implements UriInterface
{
    public function __construct(private UriInterface $uri, private string $path)
    {
    }

    #[Override]
    public function getScheme(): string
    {
        return $this->uri->getScheme();
    }

    #[Override]
    public function getAuthority(): string
    {
        return $this->uri->getAuthority();
    }

    #[Override]
    public function getUserInfo(): string
    {
        return $this->uri->getUserInfo();
    }

    #[Override]
    public function getHost(): string
    {
        return $this->uri->getHost();
    }

    #[Override]
    public function getPort(): ?int
    {
        return $this->uri->getPort();
    }

    #[Override]
    public function getPath(): string
    {
        return $this->path;
    }

    #[Override]
    public function getQuery(): string
    {
        return $this->uri->getQuery();
    }

    #[Override]
    public function getFragment(): string
    {
        return $this->uri->getFragment();
    }

    #[Override]
    public function withScheme(string $scheme): UriInterface
    {
        return new self($this->uri->withScheme($scheme), $this->path);
    }

    #[Override]
    public function withUserInfo(string $user, ?string $password = null): UriInterface
    {
        return new self($this->uri->withUserInfo($user, $password), $this->path);
    }

    #[Override]
    public function withHost(string $host): UriInterface
    {
        return new self($this->uri->withHost($host), $this->path);
    }

    #[Override]
    public function withPort(?int $port): UriInterface
    {
        return new self($this->uri->withPort($port), $this->path);
    }

    #[Override]
    public function withPath(string $path): UriInterface
    {
        return new self($this->uri, $path);
    }

    #[Override]
    public function withQuery(string $query): UriInterface
    {
        return new self($this->uri->withQuery($query), $this->path);
    }

    #[Override]
    public function withFragment(string $fragment): UriInterface
    {
        return new self($this->uri->withFragment($fragment), $this->path);
    }

    #[Override]
    public function __toString(): string
    {
        return $this->getScheme() . '://' . $this->getAuthority() . $this->path;
    }
}
