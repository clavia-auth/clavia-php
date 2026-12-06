<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit\Api;

use Clavia\Sdk\Test\Unit\Fake\EdDsaSigner;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\Signature\Algorithm\Ed25519;
use Jose\Component\Signature\Algorithm\ES256;
use Jose\Component\Signature\Algorithm\ES384;
use Jose\Component\Signature\Algorithm\HS256;
use Jose\Component\Signature\Algorithm\PS256;
use Jose\Component\Signature\Algorithm\RS256;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\Serializer\CompactSerializer;

use function array_filter;
use function base64_encode;
use function bin2hex;
use function hash;
use function json_encode;
use function random_bytes;
use function rtrim;
use function strtr;

use const JSON_THROW_ON_ERROR;
use const JSON_UNESCAPED_SLASHES;

/**
 * Keys the tests hold, and access tokens signed with them: the issuer's (an EC key `ec`, an RSA key `rsa`, both
 * published in its JWK set) and an attacker's (`foreign`, published nowhere). And a client's DPoP keys, with the
 * proofs they make: P-256 (`client`), Ed25519 (`edClient`), RSA 2048 (`rsaClient`), RSA 1024 (`weakClient`), a
 * shared secret (`secretClient`), P-384 (`p384Client`), and two Edwards keys no proof may use, X25519 (`x25519Client`)
 * and Ed448 (`ed448Client`).
 */
final class Tokens
{
    public const string ISSUER = 'https://auth.example.com';
    public const string AUDIENCE = 'https://reports.example.com';

    private static ?self $instance = null;

    private function __construct(
        public readonly JWK $ec,
        public readonly JWK $rsa,
        public readonly JWK $foreign,
        public readonly JWK $client,
        public readonly JWK $edClient,
        public readonly JWK $rsaClient,
        public readonly JWK $weakClient,
        public readonly JWK $secretClient,
        public readonly JWK $p384Client,
        public readonly JWK $x25519Client,
        public readonly JWK $ed448Client,
    ) {
    }

    /** One set of keys for every test: an RSA key is slow to make. */
    public static function keys(): self
    {
        return self::$instance ??= new self(
            (new JWKFactory())->ec('P-256', ['kid' => 'ec', 'alg' => 'ES256', 'use' => 'sig']),
            (new JWKFactory())->rsa(2048, ['kid' => 'rsa', 'alg' => 'RS256', 'use' => 'sig']),
            (new JWKFactory())->ec('P-256', ['kid' => 'foreign', 'alg' => 'ES256', 'use' => 'sig']),
            (new JWKFactory())->ec('P-256'),
            (new JWKFactory())->okp('Ed25519'),
            (new JWKFactory())->rsa(2048),
            (new JWKFactory())->rsa(1024),
            (new JWKFactory())->oct(256),
            (new JWKFactory())->ec('P-384'),
            (new JWKFactory())->okp('X25519'),
            (new JWKFactory())->okp('Ed448'),
        );
    }

    /** The key with no `alg`, to sign with an algorithm it is not for. */
    public function withoutAlg(JWK $key): JWK
    {
        $values = $key->all();
        unset($values['alg']);

        return new JWK($values);
    }

    /** @return array{keys: list<array<array-key, mixed>>} the issuer's JWK set, public parts only */
    public function jwks(): array
    {
        return ['keys' => [$this->ec->toPublic()->all(), $this->rsa->toPublic()->all()]];
    }

    /**
     * The claims of a good access token at now, with the claims over them.
     *
     * @param array<string, mixed> $claims
     * @return array<string, mixed>
     */
    public static function claims(int $now, array $claims = []): array
    {
        return $claims + [
            'iss' => self::ISSUER,
            'aud' => self::AUDIENCE,
            'sub' => 'user_1',
            'client_id' => 'reports-app',
            'scope' => 'read:reports write:reports',
            'iat' => $now,
            'exp' => $now + 300,
            'auth_time' => $now - 60,
            'acr' => 'urn:clavia:password',
            'jti' => 'jti-1',
        ];
    }

    /**
     * The claims signed by the key with the algorithm, under a header of `typ` `at+jwt` and the key's `kid`, with
     * the header given over it (a null removes a member).
     *
     * @param array<string, mixed> $claims
     * @param array<string, mixed> $header
     */
    public function sign(array $claims, ?JWK $key = null, string $alg = 'ES256', array $header = []): string
    {
        $key ??= $this->ec;
        $algorithm = match ($alg) {
            'RS256' => new RS256(),
            'PS256' => new PS256(),
            'HS256' => new HS256(),
            default => new ES256(),
        };
        $jws = (new JWSBuilder(new AlgorithmManager([$algorithm])))
            ->withPayload(json_encode($claims, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES))
            ->addSignature($key, array_filter(
                $header + ['alg' => $alg, 'typ' => 'at+jwt', 'kid' => $key->get('kid')],
                static fn (mixed $value): bool => $value !== null,
            ))
            ->build();

        return (new CompactSerializer())->serialize($jws, 0);
    }

    /** The RFC 7638 thumbprint of the key's public part: the `cnf.jkt` a token bound to it carries. */
    public static function jkt(JWK $key): string
    {
        return $key->toPublic()->thumbprint('sha256');
    }

    /**
     * A DPoP proof by the key for the access token, on GET https://reports.example.com/reports at now, with the claims
     * and the header over what a good one holds.
     *
     * @param array<string, mixed> $claims
     * @param array<string, mixed> $header
     */
    public function proof(
        string $accessToken,
        int $now,
        ?JWK $key = null,
        string $alg = 'ES256',
        array $claims = [],
        array $header = [],
    ): string {
        $key ??= $this->client;
        $algorithm = match ($alg) {
            'RS256' => new RS256(),
            'PS256' => new PS256(),
            'Ed25519' => new Ed25519(),
            'EdDSA' => new EdDsaSigner(),
            'HS256' => new HS256(),
            'ES384' => new ES384(),
            default => new ES256(),
        };
        $claims += [
            'jti' => bin2hex(random_bytes(12)),
            'htm' => 'GET',
            'htu' => 'https://reports.example.com/reports',
            'iat' => $now,
            'ath' => rtrim(strtr(base64_encode(hash('sha256', $accessToken, true)), '+/', '-_'), '='),
        ];
        $jws = (new JWSBuilder(new AlgorithmManager([$algorithm])))
            ->withPayload(json_encode(
                array_filter($claims, static fn (mixed $value): bool => $value !== null),
                JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES,
            ))
            ->addSignature($key, $header + ['alg' => $alg, 'typ' => 'dpop+jwt', 'jwk' => $key->toPublic()->all()])
            ->build();

        return (new CompactSerializer())->serialize($jws, 0);
    }

    /**
     * A token with no signature at all, as `alg: none` makes it.
     *
     * @param array<string, mixed> $claims
     */
    public static function unsigned(array $claims): string
    {
        return self::encode(['alg' => 'none', 'typ' => 'at+jwt', 'kid' => 'ec']) . '.' . self::encode($claims) . '.';
    }

    /** @param array<string, mixed> $value */
    private static function encode(array $value): string
    {
        return rtrim(strtr(base64_encode(json_encode($value, JSON_THROW_ON_ERROR)), '+/', '-_'), '=');
    }
}
