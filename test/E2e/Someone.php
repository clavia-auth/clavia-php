<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\E2e;

use RuntimeException;

/**
 * A person registered at Clavia for this run: what they sign in with, and the secret of the authenticator app they
 * set up, once they have.
 */
final class Someone
{
    private ?string $secret = null;

    public function __construct(
        public readonly string $id,
        public readonly string $email,
        public readonly string $password,
        public readonly string $name,
    ) {
    }

    /** The authenticator app is set up with \$secret: its codes come from it from now on. */
    public function enrol(string $secret): string
    {
        return $this->secret = $secret;
    }

    public function totpSecret(): string
    {
        return $this->secret
            ?? throw new RuntimeException('Clavia asks for a code, and no authenticator app is set up.');
    }
}
