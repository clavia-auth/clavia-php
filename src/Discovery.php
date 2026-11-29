<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk;

use Clavia\Sdk\Internal\InMemoryCache;
use Clavia\Sdk\Internal\IssuerHttp;
use Clavia\Sdk\Internal\SystemClock;
use Psr\Clock\ClockInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use Psr\SimpleCache\CacheInterface;

use function is_array;
use function is_int;
use function min;
use function preg_match;
use function strlen;

/**
 * The issuer's discovery document, fetched from `/.well-known/openid-configuration` (OpenID Connect Discovery
 * §4) over the PSR-18 client, and kept for the response's `Cache-Control: max-age`, at most a day (an hour when
 * the issuer gives none; never with `no-store`). It is kept in the PSR-16 cache when one is given, so every
 * process shares it, in this object's memory otherwise.
 *
 * Every call to the issuer goes to the issuer's own endpoints, over https, with `GET`, and follows no redirect:
 * a `3xx` is an {@see IssuerUnavailable}, as is any answer that is not the JSON expected. PSR-18 leaves redirects
 * to the client: configure yours to follow none (Guzzle's `sendRequest()` follows none; Symfony's
 * `Psr18Client` needs `max_redirects: 0`). Failures are logged through the PSR-3 logger by endpoint and status.
 *
 * Example:
 *
 * ```php
 * $discovery = new Discovery(
 *     Issuer::fromEnvironment(),
 *     $psr18Client,
 *     $psr17Factory,                       // requests
 *     $psr17Factory,                       // streams
 *     cache: $psr16Cache,
 *     logger: $logger,
 * );
 * $document = $discovery->document();     // DiscoveryDocument
 * $key = $discovery->keys()->key($kid);   // Jose\Component\Core\JWK|null
 * ```
 */
final class Discovery
{
    /** The longest the document is kept, whatever its `max-age`. */
    public const int MOST_SECONDS = 86_400;

    /** How long the document is kept when the issuer gives no `max-age`. */
    public const int DEFAULT_SECONDS = 3_600;

    private const string CACHE = 'discovery';

    private readonly IssuerHttp $http;

    private ?KeySet $keys = null;

    public function __construct(
        Issuer $issuer,
        ClientInterface $client,
        RequestFactoryInterface $requests,
        StreamFactoryInterface $streams,
        ?CacheInterface $cache = null,
        ?ClockInterface $clock = null,
        ?LoggerInterface $logger = null,
    ) {
        $clock ??= new SystemClock();
        $this->http = new IssuerHttp(
            $issuer,
            $client,
            $requests,
            $streams,
            $cache ?? new InMemoryCache($clock),
            $clock,
            $logger ?? new NullLogger(),
        );
    }

    public function issuer(): Issuer
    {
        return $this->http->issuer;
    }

    /**
     * The discovery document, from the cache while it is fresh, from the issuer otherwise.
     *
     * @throws IssuerUnavailable
     */
    public function document(): DiscoveryDocument
    {
        $now = $this->http->now();
        /** @var mixed $cached */
        $cached = $this->http->cached(self::CACHE);
        if (is_array($cached) && is_int($cached['until'] ?? null) && $now < $cached['until']) {
            /** @var mixed $metadata */
            $metadata = $cached['metadata'] ?? null;
            if (is_array($metadata)) {
                try {
                    /** @var array<string, mixed> $metadata */
                    return DiscoveryDocument::fromMetadata($this->http->issuer, $metadata);
                } catch (IssuerUnavailable) {
                    // A cache entry that no longer reads is a miss: the issuer is asked again.
                }
            }
        }

        [$metadata, $response] = $this->http->getJson(
            IssuerUnavailable::DISCOVERY,
            $this->http->issuer->discoveryUrl(),
        );
        try {
            $document = DiscoveryDocument::fromMetadata($this->http->issuer, $metadata);
        } catch (IssuerUnavailable $error) {
            throw $this->http->failed($error);
        }

        $seconds = self::maxAge($response->getHeaderLine('Cache-Control'));
        if ($seconds > 0) {
            $this->http->cache(self::CACHE, ['until' => $now + $seconds, 'metadata' => $metadata], $seconds);
        }

        return $document;
    }

    /**
     * What every call to the issuer goes through, for the SDK's other parts (introspection, the token endpoint).
     *
     * @internal
     * @psalm-internal Clavia\Sdk
     */
    public function http(): IssuerHttp
    {
        return $this->http;
    }

    /** The issuer's keys, fetched from the document's `jwks_uri` through the same client, cache and clock. */
    public function keys(): KeySet
    {
        return $this->keys ??= new KeySet($this, $this->http);
    }

    /**
     * How long a response may be kept (RFC 9111 §5.2.2): none with `no-store` or `no-cache`, its `max-age`
     * otherwise, at most a day, and an hour when it names none.
     */
    private static function maxAge(string $cacheControl): int
    {
        if (preg_match('/(?:^|,)\s*(?:no-store|no-cache)\s*(?:,|$)/i', $cacheControl) === 1) {
            return 0;
        }
        if (preg_match('/(?:^|,)\s*max-age\s*=\s*"?(\d+)"?\s*(?:,|$)/i', $cacheControl, $match) !== 1) {
            return self::DEFAULT_SECONDS;
        }

        return strlen($match[1]) > 6 ? self::MOST_SECONDS : min((int) $match[1], self::MOST_SECONDS);
    }
}
