<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Internal;

use Clavia\Sdk\ReplayCache;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\Signature\Algorithm\Ed25519;
use Jose\Component\Signature\Algorithm\ES256;
use Jose\Component\Signature\Algorithm\RS256;
use Jose\Component\Signature\JWSVerifier;
use Jose\Component\Signature\Serializer\CompactSerializer;
use RuntimeException;
use Throwable;

use function array_intersect;
use function array_key_exists;
use function array_keys;
use function base64_decode;
use function base64_encode;
use function hash;
use function hash_equals;
use function is_array;
use function is_int;
use function is_string;
use function json_decode;
use function max;
use function rtrim;
use function strlen;
use function strtr;

use const JSON_THROW_ON_ERROR;

/**
 * A DPoP proof checked as RFC 9449 §4.3 and §7 say, and as Clavia checks proofs to its own resources
 * (`CheckSenderConstraint`, clavia's `docs/design/dpop.md`):
 *
 * - `typ` `dpop+jwt`; the algorithm ES256, Ed25519, EdDSA or RS256, with a public key of the type it signs with in
 *   the header (`jwk`: P-256, Ed25519 for both Edwards names, or RSA of 2048 bits or more), whose own `alg`, if
 *   any, is the header's (RFC 9864 §7); never a private member, never PS256 (the library checks RSA-PSS in pure PHP,
 *   a second of CPU a proof: a forged one would be a cheap denial of service). `EdDSA` is RFC 8037's name for the
 *   same signature as RFC 9864's `Ed25519`, deprecated by it (§4.1.2) and still accepted, as Clavia accepts it,
 *   until Clavia's 1.0.0 (clavia's `docs/design/dpop.md` §12.2); the key's thumbprint, and so the binding, is the
 *   same under either name;
 * - `htm` the request's method, `htu` the URL the API says the request is for (never one built from `Host`), both
 *   normalised;
 * - `iat` at most {@see DpopProof::LIFETIME_SECONDS} old and {@see DpopProof::SKEW_SECONDS} ahead;
 * - `ath` the access token's hash; the key's RFC 7638 thumbprint the one the token is bound to;
 * - its `jti` claimed once per key, last, so a proof that fails another check spends nothing, and remembered past
 *   the last second the proof could be accepted.
 *
 * @internal
 * @psalm-internal Clavia\Sdk
 */
final class DpopProof
{
    /** The signature algorithms a proof may use, as a challenge's `algs` names them, in Clavia's order. */
    public const array ALGORITHMS = ['ES256', 'Ed25519', 'EdDSA', 'RS256'];

    /** How old a proof's `iat` may be: Clavia's `CLAVIA_DPOP_PROOF_LIFETIME` default. */
    public const int LIFETIME_SECONDS = 60;

    /** How far ahead of this clock a proof's `iat` may be. */
    public const int SKEW_SECONDS = 5;

    private const array PRIVATE_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'];

    /**
     * Whether \$proof is good for this request, made by the key \$jkt names, and never seen before.
     *
     * @throws RuntimeException when the replay cache cannot answer
     */
    public static function holds(
        string $proof,
        string $method,
        string $url,
        string $accessToken,
        string $jkt,
        int $now,
        ReplayCache $replays,
    ): bool {
        $claims = self::verified($proof, $jkt);
        if ($claims === null) {
            return false;
        }
        [$jti, $htm, $htu, $iat, $ath] = $claims;
        $age = $now - $iat;
        if (
            $htm !== $method
            || !Url::sameResource($htu, $url)
            || $age > self::LIFETIME_SECONDS
            || $age < -self::SKEW_SECONDS
            || !hash_equals(self::hashOf($accessToken), $ath)
        ) {
            return false;
        }

        // RFC 9449 §11.1: once per key, remembered for as long as the proof could still be accepted (until it is
        // LIFETIME_SECONDS past its iat, which may be ahead of now), with the skew again for processes whose clocks
        // differ, and a second for a cache that counts whole seconds.
        return $replays->claim(
            'dpop:' . $jkt . ':' . hash('sha256', $jti),
            max(1, $iat + self::LIFETIME_SECONDS - $now) + self::SKEW_SECONDS + 1,
        );
    }

    /** `ath`: the base64url SHA-256 of an access token (RFC 9449 §4.2). */
    public static function hashOf(string $accessToken): string
    {
        return rtrim(strtr(base64_encode(hash('sha256', $accessToken, true)), '+/', '-_'), '=');
    }

    /**
     * The proof's `jti`, `htm`, `htu`, `iat` and `ath` once its signature holds with the key in its header, and
     * that key is the one \$jkt names; null otherwise.
     *
     * @return array{string, string, string, int, string}|null
     */
    private static function verified(string $proof, string $jkt): ?array
    {
        // The proof is the caller's: whatever the library throws reading it is a proof refused.
        try {
            $jws = (new CompactSerializer())->unserialize($proof);
            if ($jws->countSignatures() !== 1 || $jws->isPayloadDetached()) {
                return null;
            }
            $header = $jws->getSignature(0)->getProtectedHeader();
            /** @var mixed $alg */
            $alg = $header['alg'] ?? null;
            /** @var mixed $members */
            $members = $header['jwk'] ?? null;
            if (
                ($header['typ'] ?? null) !== 'dpop+jwt'
                || !is_string($alg)
                || !is_array($members)
                || array_key_exists('crit', $header)
                || array_intersect(array_keys($members), self::PRIVATE_MEMBERS) !== []
            ) {
                return null;
            }
            /** @var array<string, mixed> $members */
            $key = new JWK($members);
            $algorithm = self::algorithm($alg, $key);
            // The key is the one the token is bound to before anything costs a signature check.
            if ($algorithm === null || !hash_equals($jkt, $key->thumbprint('sha256'))) {
                return null;
            }
            if (!(new JWSVerifier(new AlgorithmManager([$algorithm])))->verifyWithKey($jws, $key, 0)) {
                return null;
            }
            /** @var mixed $claims */
            $claims = json_decode($jws->getPayload() ?? '', true, 8, JSON_THROW_ON_ERROR);
        } catch (Throwable) {
            return null;
        }
        if (!is_array($claims)) {
            return null;
        }
        /** @var mixed $jti */
        $jti = $claims['jti'] ?? null;
        /** @var mixed $htm */
        $htm = $claims['htm'] ?? null;
        /** @var mixed $htu */
        $htu = $claims['htu'] ?? null;
        /** @var mixed $iat */
        $iat = $claims['iat'] ?? null;
        /** @var mixed $ath */
        $ath = $claims['ath'] ?? null;
        if (
            !is_string($jti) || $jti === '' || strlen($jti) > 256
            || !is_string($htm) || $htm === ''
            || !is_string($htu) || $htu === ''
            || !is_int($iat)
            || !is_string($ath) || $ath === ''
        ) {
            return null;
        }

        return [$jti, $htm, $htu, $iat, $ath];
    }

    /** The algorithm \$alg names, when \$key is of the type it signs with; null otherwise. */
    private static function algorithm(string $alg, JWK $key): ES256|Ed25519|PolymorphicEdDsa|RS256|null
    {
        /** @var mixed $kty */
        $kty = $key->get('kty');
        /** @var mixed $crv */
        $crv = $key->has('crv') ? $key->get('crv') : null;
        /** @var mixed $modulus */
        $modulus = $key->has('n') ? $key->get('n') : null;

        return match (true) {
            $alg === 'ES256' && $kty === 'EC' && $crv === 'P-256' => new ES256(),
            $alg === 'Ed25519' && $kty === 'OKP' && $crv === 'Ed25519' => new Ed25519(),
            $alg === 'EdDSA' && $kty === 'OKP' && $crv === 'Ed25519' => new PolymorphicEdDsa(),
            $alg === 'RS256' && $kty === 'RSA' && is_string($modulus) && self::bytes($modulus) >= 256 => new RS256(),
            default => null,
        };
    }

    private static function bytes(string $base64Url): int
    {
        $decoded = base64_decode(strtr($base64Url, '-_', '+/'), true);

        return $decoded === false ? 0 : strlen($decoded);
    }
}
