<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\E2e;

use Clavia\Sdk\Test\Unit\Fake\EdDsaSigner;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\Signature\Algorithm\Ed25519;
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

/**
 * A client's DPoP key, and the proofs it makes (RFC 9449 §4.2): for the token endpoint, and for an API. A P-256 key
 * signs ES256; an Ed25519 key ({@see Prover::edwards()}) signs RFC 9864's `Ed25519`, or RFC 8037's `EdDSA` as a
 * client made before it does: the same signature under either name.
 */
final readonly class Prover
{
    private JWK $key;

    public function __construct(?JWK $key = null)
    {
        $this->key = $key ?? (new JWKFactory())->ec('P-256');
    }

    public static function edwards(): self
    {
        return new self((new JWKFactory())->okp('Ed25519'));
    }

    public function proof(
        string $method,
        string $url,
        ?string $accessToken = null,
        ?string $nonce = null,
        ?string $alg = null,
    ): string {
        $alg ??= $this->key->get('kty') === 'OKP' ? 'Ed25519' : 'ES256';
        $algorithm = match ($alg) {
            'Ed25519' => new Ed25519(),
            'EdDSA' => new EdDsaSigner(),
            default => new ES256(),
        };
        $claims = ['jti' => bin2hex(random_bytes(16)), 'htm' => $method, 'htu' => $url, 'iat' => time()];
        if ($accessToken !== null) {
            $claims['ath'] = rtrim(strtr(base64_encode(hash('sha256', $accessToken, true)), '+/', '-_'), '=');
        }
        if ($nonce !== null) {
            $claims['nonce'] = $nonce;
        }
        $jws = (new JWSBuilder(new AlgorithmManager([$algorithm])))
            ->withPayload(json_encode($claims, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES))
            ->addSignature($this->key, ['alg' => $alg, 'typ' => 'dpop+jwt', 'jwk' => $this->key->toPublic()->all()])
            ->build();

        return (new CompactSerializer())->serialize($jws, 0);
    }
}
