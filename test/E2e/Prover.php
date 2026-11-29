<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\E2e;

use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\Signature\Algorithm\ES256;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\Serializer\CompactSerializer;

use function base64_encode;
use function bin2hex;
use function hash;
use function json_encode;
use function random_bytes;
use function rtrim;
use function strtr;
use function time;

use const JSON_THROW_ON_ERROR;
use const JSON_UNESCAPED_SLASHES;

/** A client's DPoP key, and the proofs it makes (RFC 9449 §4.2): for the token endpoint, and for an API. */
final readonly class Prover
{
    private JWK $key;

    public function __construct()
    {
        $this->key = JWKFactory::createECKey('P-256');
    }

    public function proof(string $method, string $url, ?string $accessToken = null, ?string $nonce = null): string
    {
        $claims = ['jti' => bin2hex(random_bytes(16)), 'htm' => $method, 'htu' => $url, 'iat' => time()];
        if ($accessToken !== null) {
            $claims['ath'] = rtrim(strtr(base64_encode(hash('sha256', $accessToken, true)), '+/', '-_'), '=');
        }
        if ($nonce !== null) {
            $claims['nonce'] = $nonce;
        }
        $jws = (new JWSBuilder(new AlgorithmManager([new ES256()])))
            ->create()
            ->withPayload(json_encode($claims, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES))
            ->addSignature($this->key, ['alg' => 'ES256', 'typ' => 'dpop+jwt', 'jwk' => $this->key->toPublic()->all()])
            ->build();

        return (new CompactSerializer())->serialize($jws, 0);
    }
}
