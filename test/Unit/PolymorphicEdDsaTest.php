<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit;

use Clavia\Sdk\Internal\PolymorphicEdDsa;
use Jose\Component\Core\Exception\InvalidKeyException;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\Signature\Algorithm\Ed25519;
use LogicException;
use PHPUnit\Framework\TestCase;

/** RFC 8037's `EdDSA`, verified as RFC 9864's `Ed25519` and never signed with. */
final class PolymorphicEdDsaTest extends TestCase
{
    public function testItVerifiesWhatEd25519SignsUnderTheOldName(): void
    {
        $key = (new JWKFactory())->okp('Ed25519');
        $signature = (new Ed25519())->sign($key, 'input');
        $alias = new PolymorphicEdDsa();

        self::assertSame('EdDSA', $alias->name());
        self::assertSame(['OKP'], $alias->allowedKeyTypes());
        self::assertTrue($alias->verify($key->toPublic(), 'input', $signature));
        self::assertFalse($alias->verify($key->toPublic(), 'other input', $signature));
    }

    public function testItRefusesAKeyOnAnotherCurve(): void
    {
        $this->expectException(InvalidKeyException::class);

        (new PolymorphicEdDsa())->verify((new JWKFactory())->okp('Ed448')->toPublic(), 'input', 'signature');
    }

    public function testItNeverSigns(): void
    {
        $this->expectException(LogicException::class);

        (new PolymorphicEdDsa())->sign((new JWKFactory())->okp('Ed25519'), 'input');
    }
}
