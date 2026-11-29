<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Application;

use Clavia\Sdk\Internal\Base64Url;
use InvalidArgumentException;
use LogicException;
use OpenSSLAsymmetricKey;
use SensitiveParameter;

use function hash;
use function hash_equals;
use function is_array;
use function is_string;
use function json_encode;
use function ltrim;
use function openssl_pkey_get_details;
use function openssl_pkey_new;
use function openssl_sign;
use function ord;
use function random_bytes;
use function str_pad;
use function strcspn;
use function strlen;
use function substr;

use const JSON_THROW_ON_ERROR;
use const JSON_UNESCAPED_SLASHES;
use const OPENSSL_ALGO_SHA256;
use const OPENSSL_KEYTYPE_EC;
use const STR_PAD_LEFT;

/**
 * A session's DPoP key (RFC 9449; clavia's `docs/design/sdks.md` §2 _DPoP (application)_): an ES256 key, P-256,
 * made at sign-in when {@see Settings::$dpop} is on, sealed with the sign-in attempt and then with the session, so
 * every process that opens the session proves possession with the same key. It never leaves the server: its private
 * part is read only to seal it, and no `var_dump()`, `print_r()` or exception shows it.
 *
 * The proofs it signs (RFC 9449 §4.2) are the SDK's own code on `ext-openssl`: `typ` `dpop+jwt`, `alg` `ES256`, the
 * public key as `jwk`, and `jti`, `htm`, `htu`, `iat`, with `ath` when it goes with an access token and `nonce` when
 * the server asked for one.
 *
 * Example:
 *
 * ```php
 * $key = DpopKey::generate();
 * $key->thumbprint();   // its RFC 7638 thumbprint: the `cnf.jkt` of a token bound to it
 * $key->publicJwk();    // ['kty' => 'EC', 'crv' => 'P-256', 'x' => …, 'y' => …]
 * ```
 */
final readonly class DpopKey
{
    /** The only algorithm a session key signs with. */
    public const string ALGORITHM = 'ES256';

    /** A P-256 coordinate, or private scalar, in bytes. */
    private const int SIZE = 32;

    private function __construct(
        #[SensitiveParameter] private string $d,
        public string $x,
        public string $y,
    ) {
    }

    /** A new key, from the system's randomness. */
    public static function generate(): self
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        $members = $key === false ? null : self::members($key);
        if ($members === null) {
            throw new LogicException('ext-openssl could not make a P-256 key.');
        }

        return new self(...$members);
    }

    /**
     * A key as it was sealed: a private EC JWK on P-256 (RFC 7518 §6.2), whose public point is the one its private
     * scalar makes.
     *
     * @param array<array-key, mixed> $jwk
     * @throws InvalidArgumentException when \$jwk is not such a key
     */
    public static function fromJwk(#[SensitiveParameter] array $jwk): self
    {
        /** @var mixed $d */
        $d = $jwk['d'] ?? null;
        /** @var mixed $x */
        $x = $jwk['x'] ?? null;
        /** @var mixed $y */
        $y = $jwk['y'] ?? null;
        $scalar = is_string($d) ? Base64Url::decode($d) : null;
        if (
            ($jwk['kty'] ?? null) !== 'EC'
            || ($jwk['crv'] ?? null) !== 'P-256'
            || $scalar === null
            || strlen($scalar) !== self::SIZE
            || !is_string($x)
            || !is_string($y)
        ) {
            throw new InvalidArgumentException('A DPoP key is a private P-256 JWK.');
        }
        // The public point is the scalar's own, never taken on trust: a key whose x and y are another's is refused.
        $key = openssl_pkey_new(['ec' => ['curve_name' => 'prime256v1', 'd' => $scalar]]);
        $members = $key === false ? null : self::members($key);
        if ($members === null || !hash_equals($members[1], $x) || !hash_equals($members[2], $y)) {
            throw new InvalidArgumentException('A DPoP key is a private P-256 JWK.');
        }

        return new self(...$members);
    }

    /**
     * The public key, as a proof's header carries it.
     *
     * @return array{kty: 'EC', crv: 'P-256', x: string, y: string}
     */
    public function publicJwk(): array
    {
        return ['kty' => 'EC', 'crv' => 'P-256', 'x' => $this->x, 'y' => $this->y];
    }

    /** The key's JWK thumbprint (RFC 7638 §3), SHA-256, base64url: what a token bound to it names as `cnf.jkt`. */
    public function thumbprint(): string
    {
        // The required members in lexicographic order, no whitespace (RFC 7638 §3.2).
        $canonical = json_encode(
            ['crv' => 'P-256', 'kty' => 'EC', 'x' => $this->x, 'y' => $this->y],
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES,
        );

        return Base64Url::encode(hash('sha256', $canonical, true));
    }

    /**
     * The private JWK, to seal with the attempt and the session: nothing else reads it.
     *
     * @internal
     * @psalm-internal Clavia\Sdk
     * @return array{kty: 'EC', crv: 'P-256', x: string, y: string, d: string}
     */
    public function privateJwk(): array
    {
        return $this->publicJwk() + ['d' => $this->d];
    }

    /**
     * A proof for a request (RFC 9449 §4.2): \$method and \$url, which loses its query and fragment; `ath` when
     * \$accessToken goes with it; `nonce` when the server asked for one; a fresh `jti`; `iat` \$now.
     *
     * @internal
     * @psalm-internal Clavia\Sdk
     */
    public function proof(
        string $method,
        string $url,
        int $now,
        #[SensitiveParameter] ?string $accessToken = null,
        ?string $nonce = null,
    ): string {
        $claims = [
            'jti' => Base64Url::encode(random_bytes(16)),
            'htm' => $method,
            'htu' => substr($url, 0, strcspn($url, '?#')),
            'iat' => $now,
        ];
        if ($accessToken !== null) {
            $claims['ath'] = Base64Url::encode(hash('sha256', $accessToken, true));
        }
        if ($nonce !== null) {
            $claims['nonce'] = $nonce;
        }
        $flags = JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES;
        $input = Base64Url::encode(json_encode(
            ['typ' => 'dpop+jwt', 'alg' => self::ALGORITHM, 'jwk' => $this->publicJwk()],
            $flags,
        )) . '.' . Base64Url::encode(json_encode($claims, $flags));

        return $input . '.' . Base64Url::encode($this->sign($input));
    }

    /** @return array<string, mixed> */
    public function __debugInfo(): array
    {
        return ['x' => $this->x, 'y' => $this->y, 'd' => '[hidden]'];
    }

    /** \$input signed with ES256: the DER signature openssl gives, as JOSE's 64 bytes `r ‖ s` (RFC 7518 §3.4). */
    private function sign(string $input): string
    {
        $scalar = (string) Base64Url::decode($this->d);
        $key = openssl_pkey_new(['ec' => ['curve_name' => 'prime256v1', 'd' => $scalar]]);
        if ($key === false || !openssl_sign($input, $der, $key, OPENSSL_ALGO_SHA256)) {
            throw new LogicException('ext-openssl could not sign a DPoP proof.');
        }

        return self::raw($der);
    }

    /**
     * `ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` (RFC 3279 §2.2.3), as two big-endian 32-byte
     * integers. A P-256 signature is at most 72 bytes of DER: every length fits in one byte.
     */
    private static function raw(string $der): string
    {
        if (strlen($der) < 8 || ord($der[0]) !== 0x30 || ord($der[1]) !== strlen($der) - 2) {
            throw new LogicException('ext-openssl gave a signature that is not DER.');
        }
        $at = 2;
        $raw = '';
        for ($part = 0; $part < 2; ++$part) {
            if (ord($der[$at] ?? "\0") !== 0x02) {
                throw new LogicException('ext-openssl gave a signature that is not DER.');
            }
            $length = ord($der[$at + 1] ?? "\0");
            $integer = ltrim(substr($der, $at + 2, $length), "\0");
            if (strlen($integer) > self::SIZE) {
                throw new LogicException('ext-openssl gave a signature that is not DER.');
            }
            $raw .= str_pad($integer, self::SIZE, "\0", STR_PAD_LEFT);
            $at += 2 + $length;
        }

        return $raw;
    }

    /**
     * The base64url private scalar and public point of \$key, each 32 bytes, or null when it is not a P-256 key.
     *
     * @return array{string, string, string}|null
     */
    private static function members(OpenSSLAsymmetricKey $key): ?array
    {
        $details = openssl_pkey_get_details($key);
        /** @var mixed $ec */
        $ec = is_array($details) ? ($details['ec'] ?? null) : null;
        if (!is_array($ec) || ($ec['curve_name'] ?? null) !== 'prime256v1') {
            return null;
        }
        $d = self::coordinate($ec['d'] ?? null);
        $x = self::coordinate($ec['x'] ?? null);
        $y = self::coordinate($ec['y'] ?? null);

        return $d === null || $x === null || $y === null ? null : [$d, $x, $y];
    }

    /** \$value, 32 bytes at most, as 32 bytes in base64url; null when it is not. */
    private static function coordinate(mixed $value): ?string
    {
        return is_string($value) && strlen($value) <= self::SIZE
            ? Base64Url::encode(str_pad($value, self::SIZE, "\0", STR_PAD_LEFT))
            : null;
    }
}
