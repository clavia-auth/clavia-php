<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Internal;

use Jose\Component\Core\JWK;
use Jose\Component\Signature\Algorithm\Ed25519;
use Jose\Component\Signature\Algorithm\SignatureAlgorithm;
use LogicException;
use Override;
use SensitiveParameter;

/**
 * RFC 8037's polymorphic `EdDSA` (§3.1), verified as RFC 9864's `Ed25519` (§2.2), the same signature over the same
 * curve under its fully-specified name: a key on any other curve is refused, so `EdDSA` never means Ed448 here.
 * RFC 9864 §4.1.2 deprecates the name, not the signatures already made with it, so this verifies and never signs.
 *
 * It stands in for the library's own `EdDSA` class, deprecated in 4.3 and a candidate for removal in 5.0 (clavia's
 * `docs/design/dpop.md` §12.2): when the SDK stops accepting the name is the design's to decide, not the library's.
 *
 * @internal
 * @psalm-internal Clavia\Sdk
 */
final readonly class PolymorphicEdDsa implements SignatureAlgorithm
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
    public function verify(JWK $key, #[SensitiveParameter] string $input, string $signature): bool
    {
        return $this->ed25519->verify($key, $input, $signature);
    }

    /** @throws LogicException always: the SDK signs nothing with a deprecated name (RFC 9864 §4.4) */
    #[Override]
    public function sign(JWK $key, string $input): string
    {
        throw new LogicException('EdDSA is verified only: sign with Ed25519 (RFC 9864 §2.2).');
    }
}
