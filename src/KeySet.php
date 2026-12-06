<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk;

use Clavia\Sdk\Internal\IssuerHttp;
use Clavia\Sdk\Internal\Jws;
use Jose\Component\Core\JWK;

use function array_is_list;
use function array_key_exists;
use function count;
use function in_array;
use function is_array;
use function is_int;
use function is_string;

/**
 * The issuer's keys (its JWK set, RFC 7517 §5), fetched from the discovery document's `jwks_uri`, and kept in the
 * same cache as the document: every process shares one fetch.
 *
 * A key is picked by its `kid`, and only a public signing key is ever picked: a key whose `use` is not `sig`,
 * a symmetric key (`oct`), and a key with a private member are dropped when the set is read; a `kid` two keys
 * share picks neither. The set is fetched again after {@see KeySet::FRESH_SECONDS}, and on an unknown `kid` at
 * most once every {@see KeySet::REFETCH_SECONDS}, so that a key Clavia has just rotated in is found without
 * letting tokens naming made-up `kid`s send a request each to the issuer. A `kid` still missing after that is
 * refused: {@see KeySet::key()} returns null.
 *
 * A token that names no key is verified by {@see KeySet::onlyKeyFor()}: the set's one signing key for the token's
 * algorithm, when it holds exactly one, as OpenID Connect Core §10.1 allows (a `kid` is required only where several
 * keys could be meant). A key is for the algorithm its own `alg` names, or those its type allows
 * ({@see Jws::keyAlgorithms()}), never the one a header names. A key published without a `kid` is kept for that, and
 * is never picked by {@see KeySet::key()}.
 *
 * {@see KeySet::known()} is the same set for a check that must not wait for the issuer: a back-channel logout token,
 * which an issuer posts (Back-Channel Logout §2.5) and may wait on before it answers anything else, as the OpenID
 * Foundation's suite does. Its keys are those already held, up to {@see KeySet::KNOWN_SECONDS} after they were fetched;
 * the issuer is asked only for a key none of them is, at most once a minute, or when none is held at all.
 *
 * When the issuer cannot be reached, the keys already held are used, a day at most after they were fetched, and
 * the issuer is not asked again for a minute; with no key held, {@see IssuerUnavailable} is thrown.
 *
 * Which algorithm a key may verify is the key's to say, never a token header's: the checks that verify a
 * signature hold to that.
 *
 * Example:
 *
 * ```php
 * $key = $discovery->keys()->key($kid);
 * if ($key === null) {
 *     // refuse the token: the issuer has no such key
 * }
 * ```
 */
final class KeySet
{
    /** How long a fetched set is used before it is fetched again. */
    public const int FRESH_SECONDS = 300;

    /** The least time between two calls to the issuer for its keys, whatever `kid` is asked for. */
    public const int REFETCH_SECONDS = 60;

    /**
     * The longest {@see KeySet::known()} uses a set without fetching it again: long enough for a logout to follow a
     * sign-in, short enough that a key the issuer withdrew is not trusted for the day kept for outages.
     */
    public const int KNOWN_SECONDS = 3_600;

    /** The longest a set is used after it was fetched, while the issuer cannot be reached. */
    private const int KEPT_SECONDS = 86_400;

    private const string CACHE = 'jwks';

    private const string ENDPOINT = 'jwks_uri';

    /** The members that hold a private or secret part of a key (RFC 7518 §6). */
    private const array PRIVATE_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'];

    /**
     * Made by {@see Discovery::keys()}.
     *
     * @internal
     * @psalm-internal Clavia\Sdk
     */
    public function __construct(
        private readonly Discovery $discovery,
        private readonly IssuerHttp $http,
        private readonly bool $heldWillDo = false,
    ) {
    }

    /**
     * The same keys, read from what is held for up to {@see KeySet::KNOWN_SECONDS} instead of
     * {@see KeySet::FRESH_SECONDS}: the issuer is called only on a miss, as for an unknown `kid`, when nothing is
     * held, or when what is held is older than that. For a back-channel logout token: an issuer that posts it may
     * answer nothing else until it is answered (Back-Channel Logout §2.5; the OpenID Foundation's suite does), so a
     * call to it there could only time out. A key the issuer has withdrawn is trusted there for at most an hour after
     * it was fetched; a logout token can end sessions, never open one.
     *
     * @internal
     * @psalm-internal Clavia\Sdk
     */
    public function known(): self
    {
        return $this->heldWillDo ? $this : new self($this->discovery, $this->http, true);
    }

    /**
     * The issuer's public signing key named $kid, or null when the issuer has none (after fetching the set again,
     * at most once a minute).
     *
     * @throws IssuerUnavailable when no key is held and the issuer cannot give any
     */
    public function key(string $kid): ?JWK
    {
        return $this->lookup(static fn (array $keys): ?array => self::find($keys, $kid));
    }

    /**
     * The issuer's only public signing key for $alg, for a token whose header names no key (OpenID Connect Core
     * §10.1): the one key whose own algorithm is $alg, or null when the set holds none or several (after fetching
     * the set again, at most once a minute, as for an unknown `kid`: an issuer that has just retired its other keys
     * is found holding one). Keys for other algorithms do not count: a set holding one RSA key and one EC key has
     * an only key for `RS256` and one for `ES256`.
     *
     * @throws IssuerUnavailable when no key is held and the issuer cannot give any
     */
    public function onlyKeyFor(string $alg): ?JWK
    {
        return $this->lookup(static function (array $keys) use ($alg): ?array {
            $found = [];
            foreach ($keys as $key) {
                if (in_array($alg, Jws::keyAlgorithms(new JWK($key)), true)) {
                    $found[] = $key;
                }
            }

            return count($found) === 1 ? $found[0] : null;
        });
    }

    /**
     * The key $pick finds in the set, fetching the set when it is stale, and again, at most once a minute, when
     * $pick finds nothing in it.
     *
     * @param callable(list<array<string, mixed>>): (array<string, mixed>|null) $pick
     * @throws IssuerUnavailable when no key is held and the issuer cannot give any
     */
    private function lookup(callable $pick): ?JWK
    {
        $now = $this->http->now();
        $held = $this->held($now);
        $fetched = false;

        $stale = $now - ($held['fetchedAt'] ?? 0) >= ($this->heldWillDo ? self::KNOWN_SECONDS : self::FRESH_SECONDS);
        if ($held === null || $held['keys'] === null || $stale) {
            if ($held !== null && $now - $held['attemptedAt'] < self::REFETCH_SECONDS) {
                if ($held['keys'] === null) {
                    throw new IssuerUnavailable(self::ENDPOINT, IssuerProblem::Throttled);
                }
            } else {
                $held = $this->fetch($held, $now);
                $fetched = true;
            }
        }
        /** @var array{keys: list<array<string, mixed>>, fetchedAt: int, attemptedAt: int} $held */
        $key = $pick($held['keys']);
        if ($key === null && !$fetched && $now - $held['attemptedAt'] >= self::REFETCH_SECONDS) {
            $held = $this->fetch($held, $now);
            /** @var array{keys: list<array<string, mixed>>, fetchedAt: int, attemptedAt: int} $held */
            $key = $pick($held['keys']);
        }

        return $key === null ? null : new JWK($key);
    }

    /**
     * Fetches the set, or, when that fails, keeps what was held and remembers the attempt.
     *
     * @param array{keys: list<array<string, mixed>>|null, fetchedAt: int, attemptedAt: int}|null $held
     * @return array{keys: list<array<string, mixed>>|null, fetchedAt: int, attemptedAt: int}
     * @throws IssuerUnavailable when it fails and no key was held
     */
    private function fetch(?array $held, int $now): array
    {
        try {
            [$json] = $this->http->getJson(self::ENDPOINT, $this->discovery->document()->jwksUri);
            $keys = self::publicSigningKeys($json);
            if ($keys === null) {
                throw $this->http->failed(new IssuerUnavailable(self::ENDPOINT, IssuerProblem::Malformed));
            }
            $held = ['keys' => $keys, 'fetchedAt' => $now, 'attemptedAt' => $now];
            $this->http->cache(self::CACHE, $held, self::KEPT_SECONDS);

            return $held;
        } catch (IssuerUnavailable $error) {
            // Keys held through an outage are kept for what is left of their day, never a day more: the attempt
            // is remembered, not the keys renewed.
            $held = ['keys' => $held['keys'] ?? null, 'fetchedAt' => $held['fetchedAt'] ?? 0, 'attemptedAt' => $now];
            $this->http->cache(
                self::CACHE,
                $held,
                $held['keys'] === null
                    ? self::REFETCH_SECONDS
                    : self::KEPT_SECONDS - ($now - $held['fetchedAt']),
            );
            if ($held['keys'] === null) {
                throw $error;
            }

            return $held;
        }
    }

    /**
     * What the cache holds, with no key older than {@see KeySet::KEPT_SECONDS} since it was fetched, whatever the
     * cache's own TTL.
     *
     * @return array{keys: list<array<string, mixed>>|null, fetchedAt: int, attemptedAt: int}|null
     */
    private function held(int $now): ?array
    {
        /** @var mixed $held */
        $held = $this->http->cached(self::CACHE);
        if (!is_array($held) || !array_key_exists('keys', $held)) {
            return null;
        }
        $fetchedAt = $held['fetchedAt'] ?? null;
        $attemptedAt = $held['attemptedAt'] ?? null;
        if (!is_int($fetchedAt) || !is_int($attemptedAt)) {
            return null;
        }
        if ($held['keys'] === null || $now - $fetchedAt >= self::KEPT_SECONDS) {
            return ['keys' => null, 'fetchedAt' => $fetchedAt, 'attemptedAt' => $attemptedAt];
        }
        // Read again as from the issuer: what a shared cache holds is held to the same rules.
        $keys = self::publicSigningKeys($held);

        return $keys === null ? null : ['keys' => $keys, 'fetchedAt' => $fetchedAt, 'attemptedAt' => $attemptedAt];
    }

    /**
     * The set's public signing keys, or null when $set is not a JWK set. A `kid`, when there is one, is a string
     * that is not empty.
     *
     * @param array<array-key, mixed> $set
     * @return list<array<string, mixed>>|null
     */
    private static function publicSigningKeys(array $set): ?array
    {
        $keys = $set['keys'] ?? null;
        if (!is_array($keys) || !array_is_list($keys)) {
            return null;
        }
        $kept = [];
        foreach ($keys as $key) {
            if (
                !is_array($key)
                || !is_string($key['kty'] ?? null)
                || $key['kty'] === 'oct'
                || (array_key_exists('kid', $key) && (!is_string($key['kid']) || $key['kid'] === ''))
                || (array_key_exists('use', $key) && $key['use'] !== 'sig')
            ) {
                continue;
            }
            foreach (self::PRIVATE_MEMBERS as $member) {
                if (array_key_exists($member, $key)) {
                    continue 2;
                }
            }
            /** @var array<string, mixed> $key */
            $kept[] = $key;
        }

        return $kept;
    }

    /**
     * The key named $kid, or null when none is, or more than one.
     *
     * @param list<array<string, mixed>> $keys
     * @return array<string, mixed>|null
     */
    private static function find(array $keys, string $kid): ?array
    {
        $found = [];
        foreach ($keys as $key) {
            if (($key['kid'] ?? null) === $kid) {
                $found[] = $key;
            }
        }

        return count($found) === 1 ? $found[0] : null;
    }
}
