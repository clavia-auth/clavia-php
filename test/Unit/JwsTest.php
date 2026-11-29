<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit;

use Clavia\Sdk\Internal\Jws;
use Jose\Component\Core\JWK;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** A key's algorithm is the key's to say, never a token header's. */
final class JwsTest extends TestCase
{
    /** @return iterable<string, array{array<string, mixed>, string|null}> */
    public static function keys(): iterable
    {
        yield 'its alg' => [['kty' => 'RSA', 'alg' => 'PS384'], 'PS384'];
        yield 'an alg not allowed' => [['kty' => 'oct', 'alg' => 'HS256'], null];
        yield 'none' => [['kty' => 'EC', 'crv' => 'P-256', 'alg' => 'none'], null];
        yield 'P-256' => [['kty' => 'EC', 'crv' => 'P-256'], 'ES256'];
        yield 'P-384' => [['kty' => 'EC', 'crv' => 'P-384'], 'ES384'];
        yield 'P-521' => [['kty' => 'EC', 'crv' => 'P-521'], 'ES512'];
        yield 'secp256k1' => [['kty' => 'EC', 'crv' => 'secp256k1'], null];
        yield 'Ed25519' => [['kty' => 'OKP', 'crv' => 'Ed25519'], 'EdDSA'];
        yield 'X25519' => [['kty' => 'OKP', 'crv' => 'X25519'], null];
        yield 'RSA, RFC 7518\'s default' => [['kty' => 'RSA'], 'RS256'];
        yield 'a shared secret' => [['kty' => 'oct'], null];
    }

    /** @param array<string, mixed> $values */
    #[DataProvider('keys')]
    public function testTheAlgorithmIsTheKeys(array $values, ?string $algorithm): void
    {
        self::assertSame($algorithm, Jws::keyAlgorithm(new JWK($values)));
    }
}
