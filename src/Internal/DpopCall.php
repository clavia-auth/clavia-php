<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Internal;

use Clavia\Sdk\Application\DpopKey;
use SensitiveParameter;

/**
 * What a call to the issuer needs to carry a DPoP proof ({@see IssuerHttp::exchange()}): the session's key, the
 * nonces its servers asked for, and the access token the proof names (`ath`) when one goes with the call.
 *
 * @internal
 * @psalm-internal Clavia\Sdk
 */
final readonly class DpopCall
{
    public function __construct(
        public DpopKey $key,
        public DpopNonces $nonces,
        #[SensitiveParameter] public ?string $accessToken = null,
    ) {
    }

    /** @return array<string, mixed> */
    public function __debugInfo(): array
    {
        return ['key' => $this->key, 'accessToken' => $this->accessToken === null ? null : '[hidden]'];
    }
}
