<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit;

use Clavia\Sdk\Discovery;
use Clavia\Sdk\Internal\Jws;
use Clavia\Sdk\Issuer;
use Clavia\Sdk\KeySet;
use Clavia\Sdk\Test\Unit\Fake\EdDsaSigner;
use Clavia\Sdk\Test\Unit\Fake\FakeClock;
use Clavia\Sdk\Test\Unit\Fake\FakeHttpClient;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\Signature\Algorithm\Ed25519;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\Serializer\CompactSerializer;
use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function array_map;

/** A key's algorithm is the key's to say, never a token header's. */
final class JwsTest extends TestCase
{
    private const string ISSUER = 'https://auth.example.com';
    private const string JWKS = 'https://auth.example.com/.well-known/jwks.json';

    /** @return iterable<string, array{array<string, mixed>, list<string>}> */
    public static function keys(): iterable
    {
        yield 'its alg' => [['kty' => 'RSA', 'alg' => 'PS384'], ['PS384']];
        yield 'an alg not allowed' => [['kty' => 'oct', 'alg' => 'HS256'], []];
        yield 'none' => [['kty' => 'EC', 'crv' => 'P-256', 'alg' => 'none'], []];
        yield 'P-256' => [['kty' => 'EC', 'crv' => 'P-256'], ['ES256']];
        yield 'P-384' => [['kty' => 'EC', 'crv' => 'P-384'], ['ES384']];
        yield 'P-521' => [['kty' => 'EC', 'crv' => 'P-521'], ['ES512']];
        yield 'secp256k1' => [['kty' => 'EC', 'crv' => 'secp256k1'], []];
        yield 'Ed25519, under either name' => [['kty' => 'OKP', 'crv' => 'Ed25519'], ['Ed25519', 'EdDSA']];
        yield 'Ed25519 for EdDSA alone' => [['kty' => 'OKP', 'crv' => 'Ed25519', 'alg' => 'EdDSA'], ['EdDSA']];
        yield 'Ed25519 for Ed25519 alone' => [['kty' => 'OKP', 'crv' => 'Ed25519', 'alg' => 'Ed25519'], ['Ed25519']];
        yield 'Ed448' => [['kty' => 'OKP', 'crv' => 'Ed448'], []];
        yield 'X25519' => [['kty' => 'OKP', 'crv' => 'X25519'], []];
        yield 'RSA, RFC 7518\'s default' => [['kty' => 'RSA'], ['RS256']];
        yield 'a shared secret' => [['kty' => 'oct'], []];
    }

    /**
     * @param array<string, mixed> $values
     * @param list<string> $algorithms
     */
    #[DataProvider('keys')]
    public function testTheAlgorithmsAreTheKeys(array $values, array $algorithms): void
    {
        self::assertSame($algorithms, Jws::keyAlgorithms(new JWK($values)));
    }

    /** @return iterable<string, array{string}> */
    public static function edwardsNames(): iterable
    {
        yield 'Ed25519' => ['Ed25519'];
        yield 'EdDSA' => ['EdDSA'];
    }

    #[DataProvider('edwardsNames')]
    public function testAnEd25519KeyWithoutAlgVerifiesUnderEitherName(string $alg): void
    {
        $key = (new JWKFactory())->okp('Ed25519', ['kid' => 'ed']);

        $verified = Jws::verified(self::signed($key, $alg), self::keySet([$key]), ['jwt']);

        self::assertSame($alg, $verified[0]['alg'] ?? null);
        self::assertSame('user_1', $verified[1]['sub'] ?? null);
    }

    #[DataProvider('edwardsNames')]
    public function testAKeyForOneNameRefusesTheOther(string $alg): void
    {
        // RFC 9864 §7 and RFC 7517 §4.4: a key that names its algorithm is for that one only.
        $other = $alg === 'Ed25519' ? 'EdDSA' : 'Ed25519';
        $key = (new JWKFactory())->okp('Ed25519', ['kid' => 'ed']);
        $published = new JWK(['alg' => $other] + $key->all());

        self::assertNull(Jws::verified(self::signed($key, $alg), self::keySet([$published]), ['jwt']));
        self::assertNotNull(Jws::verified(self::signed($key, $other), self::keySet([$published]), ['jwt']));
    }

    #[DataProvider('edwardsNames')]
    public function testAnEdwardsNameIsRefusedOverAnotherCurve(string $alg): void
    {
        $ed25519 = (new JWKFactory())->okp('Ed25519', ['kid' => 'ed']);
        $ed448 = new JWK(['kid' => 'ed', 'alg' => $alg] + (new JWKFactory())->okp('Ed448')->all());

        self::assertNull(Jws::verified(self::signed($ed25519, $alg), self::keySet([$ed448]), ['jwt']));
    }

    /** @param list<JWK> $keys */
    private static function keySet(array $keys): KeySet
    {
        $http = new FakeHttpClient();
        $http->answer(
            self::ISSUER . '/.well-known/openid-configuration',
            $http->json(['issuer' => self::ISSUER, 'jwks_uri' => self::JWKS]),
        );
        $http->answer(self::JWKS, $http->json([
            'keys' => array_map(static fn (JWK $key): array => $key->toPublic()->all(), $keys),
        ]));

        return (new Discovery(
            Issuer::fromUrl(self::ISSUER),
            $http,
            new Psr17Factory(),
            new Psr17Factory(),
            clock: new FakeClock(),
        ))->keys();
    }

    private static function signed(JWK $key, string $alg): string
    {
        $jws = (new JWSBuilder(new AlgorithmManager([$alg === 'EdDSA' ? new EdDsaSigner() : new Ed25519()])))
            ->withPayload('{"sub":"user_1"}')
            ->addSignature($key, ['alg' => $alg, 'typ' => 'JWT', 'kid' => $key->get('kid')])
            ->build();

        return (new CompactSerializer())->serialize($jws, 0);
    }
}
