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
use Clavia\Sdk\KeySet;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\Signature\Algorithm\Ed25519;
use Jose\Component\Signature\Algorithm\ES256;
use Jose\Component\Signature\Algorithm\ES384;
use Jose\Component\Signature\Algorithm\ES512;
use Jose\Component\Signature\Algorithm\PS256;
use Jose\Component\Signature\Algorithm\PS384;
use Jose\Component\Signature\Algorithm\PS512;
use Jose\Component\Signature\Algorithm\RS256;
use Jose\Component\Signature\Algorithm\RS384;
use Jose\Component\Signature\Algorithm\RS512;
use Jose\Component\Signature\Algorithm\SignatureAlgorithm;
use Jose\Component\Signature\JWSVerifier;
use Jose\Component\Signature\Serializer\CompactSerializer;
use stdClass;
use Throwable;

use function array_key_exists;
use function in_array;
use function is_array;
use function is_string;
use function json_decode;
use function str_starts_with;
use function strtolower;
use function substr;

use const JSON_THROW_ON_ERROR;

/**
 * A compact JWS checked as every token the SDK reads is (clavia's `docs/design/sdks.md` §2 and §7): the issuer's key by
 * `kid` (or, for a token that may name none, the issuer's only key for its algorithm), verified with **the key's own
 * algorithm**, which the header must name; never `none`, never a shared secret, never an algorithm the header chooses.
 * Its `typ` is one the caller expects, and it carries no `crit` parameter (RFC 7515 §4.1.11: none is understood here).
 *
 * It checks the signature only; the claims are the caller's to check.
 *
 * @internal
 * @psalm-internal Clavia\Sdk
 */
final class Jws
{
    /**
     * The signature algorithms a token may use: a key pair always, never `none` or a shared secret. `Ed25519` and
     * `EdDSA` are the same signature (RFC 9864 §2.2 names RFC 8037's `EdDSA` over Ed25519 fully, and deprecates the
     * old name, §4.1.2): both are verified, over an Ed25519 key only.
     */
    public const array ALGORITHMS = [
        'ES256', 'ES384', 'ES512', 'Ed25519', 'EdDSA', 'PS256', 'PS384', 'PS512', 'RS256', 'RS384', 'RS512',
    ];

    /**
     * The token's header and claims once its signature holds, or null when it does not, or the token is not a
     * compact JWS of one of \$types (compared without case, `application/` optional, RFC 7515 §4.1.9). With
     * \$untyped, a token with no `typ` at all is taken too: an ID token, which OpenID Connect Core does not type.
     * With \$unnamedKey, a token whose header has no `kid` is verified by the issuer's only key for the header's
     * algorithm, and refused when the issuer has several or none (OpenID Connect Core §10.1): an ID token, or a logout
     * token, checked as one (Back-Channel Logout §2.6). An access token always names its key. With \$algorithm, the
     * header must name that one: the client's registered algorithm, for an ID token or a logout token (OpenID Connect
     * Core §3.1.3.7 step 7), whatever other algorithms the issuer's keys are for.
     *
     * @param list<string> $types
     * @return array{array<string, mixed>, array<string, mixed>}|null
     * @throws IssuerUnavailable when the issuer's keys cannot be read
     */
    public static function verified(
        string $token,
        KeySet $keys,
        array $types,
        bool $untyped = false,
        bool $unnamedKey = false,
        ?string $algorithm = null,
    ): ?array {
        // The token is the caller's: whatever the library throws reading it is a token refused, not a failure.
        try {
            $jws = (new CompactSerializer())->unserialize($token);
            if ($jws->countSignatures() !== 1 || $jws->isPayloadDetached()) {
                return null;
            }
            $header = $jws->getSignature(0)->getProtectedHeader();
        } catch (Throwable) {
            return null;
        }
        $alg = $header['alg'] ?? null;
        /** @var mixed $kid */
        $kid = $header['kid'] ?? null;
        if (
            !is_string($alg)
            || ($algorithm !== null && $alg !== $algorithm)
            || !(is_string($kid) || ($unnamedKey && !array_key_exists('kid', $header)))
            || !(self::typed($header['typ'] ?? null, $types) || ($untyped && !array_key_exists('typ', $header)))
            || array_key_exists('crit', $header)
            || array_key_exists('b64', $header)
        ) {
            return null;
        }

        $key = is_string($kid) ? $keys->key($kid) : $keys->onlyKeyFor($alg);
        if ($key === null || !in_array($alg, self::keyAlgorithms($key), true)) {
            return null;
        }
        $algorithm = self::algorithm($alg);
        if ($algorithm === null) {
            return null;
        }
        try {
            if (!(new JWSVerifier(new AlgorithmManager([$algorithm])))->verifyWithKey($jws, $key, 0)) {
                return null;
            }
            $payload = $jws->getPayload() ?? '';
            $object = json_decode($payload, false, 64, JSON_THROW_ON_ERROR);
            /** @var mixed $claims */
            $claims = json_decode($payload, true, 64, JSON_THROW_ON_ERROR);
        } catch (Throwable) {
            return null;
        }
        if (!$object instanceof stdClass || !is_array($claims)) {
            return null;
        }

        /** @var array<string, mixed> $header */
        /** @var array<string, mixed> $claims */
        return [$header, $claims];
    }

    /**
     * The algorithms a key is for: its `alg`, or, without one, those its type allows (`ES256` for P-256, `Ed25519`
     * and `EdDSA` for Ed25519, RFC 9864 §5: the key is the same under either name). An RSA key without `alg` could be
     * `RS256` or `PS256`: it is taken as `RS256`, RFC 7518's default, and nothing else. None for any other key.
     *
     * @return list<string>
     */
    public static function keyAlgorithms(JWK $key): array
    {
        $alg = $key->has('alg') ? $key->get('alg') : null;
        if ($alg !== null) {
            return is_string($alg) && in_array($alg, self::ALGORITHMS, true) ? [$alg] : [];
        }
        /** @var mixed $crv */
        $crv = $key->has('crv') ? $key->get('crv') : null;

        return match ($key->get('kty')) {
            'EC' => match ($crv) {
                'P-256' => ['ES256'],
                'P-384' => ['ES384'],
                'P-521' => ['ES512'],
                default => [],
            },
            'OKP' => $crv === 'Ed25519' ? ['Ed25519', 'EdDSA'] : [],
            'RSA' => ['RS256'],
            default => [],
        };
    }

    private static function algorithm(string $alg): ?SignatureAlgorithm
    {
        return match ($alg) {
            'ES256' => new ES256(),
            'ES384' => new ES384(),
            'ES512' => new ES512(),
            'Ed25519' => new Ed25519(),
            'EdDSA' => new PolymorphicEdDsa(),
            'PS256' => new PS256(),
            'PS384' => new PS384(),
            'PS512' => new PS512(),
            'RS256' => new RS256(),
            'RS384' => new RS384(),
            'RS512' => new RS512(),
            default => null,
        };
    }

    /** @param list<string> $types */
    private static function typed(mixed $typ, array $types): bool
    {
        if (!is_string($typ)) {
            return false;
        }
        $typ = strtolower($typ);
        if (str_starts_with($typ, 'application/')) {
            $typ = substr($typ, 12);
        }

        return in_array($typ, $types, true);
    }
}
