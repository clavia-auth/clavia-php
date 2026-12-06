<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit\Fake;

use Jose\Component\Core\JWK;
use Jose\Component\Signature\Algorithm\Ed25519;
use Jose\Component\Signature\Algorithm\SignatureAlgorithm;
use Override;

/**
 * A client made before RFC 9864, signing as RFC 8037's `EdDSA`: the bytes of `Ed25519` under the old name (RFC 9864
 * §2.2), with no deprecated class of the library.
 */
final readonly class EdDsaSigner implements SignatureAlgorithm
{
    private Ed25519 $ed25519;

    public function __construct()
    {
        $this->ed25519 = new Ed25519();
    }

    #[Override]
    public function name(): string
    {
        return 'EdDSA';
    }

    #[Override]
    public function allowedKeyTypes(): array
    {
        return $this->ed25519->allowedKeyTypes();
    }

    #[Override]
    public function sign(JWK $key, string $input): string
    {
        return $this->ed25519->sign($key, $input);
    }

    #[Override]
    public function verify(JWK $key, string $input, string $signature): bool
    {
        return $this->ed25519->verify($key, $input, $signature);
    }
}
