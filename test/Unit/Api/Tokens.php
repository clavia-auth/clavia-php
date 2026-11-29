<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit\Api;

use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\Signature\Algorithm\ES256;
use Jose\Component\Signature\Algorithm\HS256;
use Jose\Component\Signature\Algorithm\PS256;
use Jose\Component\Signature\Algorithm\RS256;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\Serializer\CompactSerializer;

use function base64_encode;
use function json_encode;
use function rtrim;
use function strtr;

use const JSON_THROW_ON_ERROR;
use const JSON_UNESCAPED_SLASHES;

/**
 * Keys the tests hold, and access tokens signed with them: the issuer's (an EC key `ec`, an RSA key `rsa`, both
 * published in its JWK set) and an attacker's (`foreign`, published nowhere).
 */
final class Tokens
{
    public const string ISSUER = 'https://auth.example.com';
    public const string AUDIENCE = 'https://reports.example.com';

    private static ?self $instance = null;

    private function __construct(public readonly JWK $ec, public readonly JWK $rsa, public readonly JWK $foreign)
    {
    }

    /** One set of keys for every test: an RSA key is slow to make. */
    public static function keys(): self
    {
        return self::$instance ??= new self(
            JWKFactory::createECKey('P-256', ['kid' => 'ec', 'alg' => 'ES256', 'use' => 'sig']),
            JWKFactory::createRSAKey(2048, ['kid' => 'rsa', 'alg' => 'RS256', 'use' => 'sig']),
            JWKFactory::createECKey('P-256', ['kid' => 'foreign', 'alg' => 'ES256', 'use' => 'sig']),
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
     * The claims of a good access token at \$now, with \$claims over them.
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
     * \$claims signed by \$key with \$alg, under a header of `typ` `at+jwt` and the key's `kid`, with \$header over it.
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
            ->create()
            ->withPayload(json_encode($claims, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES))
            ->addSignature($key, $header + ['alg' => $alg, 'typ' => 'at+jwt', 'kid' => $key->get('kid')])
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
