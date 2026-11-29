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
use Clavia\Sdk\Application\Person;
use Clavia\Sdk\Application\ReturnTo;
use Clavia\Sdk\Application\Session;
use Clavia\Sdk\Application\SessionKeys;
use Clavia\Sdk\Application\SignInAttempt;
use Clavia\Sdk\Application\TokenSet;
use InvalidArgumentException;
use JsonException;

use function array_is_list;
use function array_key_exists;
use function is_array;
use function is_int;
use function is_string;
use function json_decode;
use function json_encode;

use const JSON_THROW_ON_ERROR;
use const JSON_UNESCAPED_SLASHES;
use const JSON_UNESCAPED_UNICODE;

/**
 * Sessions and sign-in attempts as sealed records (clavia's `docs/design/sdks.md` §4): JSON, sealed by the
 * {@see SessionKeys} for what the record is kept under (`clavia:session:<handle digest>`, `clavia:attempt:<state>`),
 * so a record moved under another key does not open. A record that does not open, or opens to something that is not
 * a session or an attempt, is no record: the caller treats it as none.
 *
 * With DPoP on, both hold the session's DPoP key as a private JWK (`tokens.dpopKey` and `dpopKey`, null without):
 * the sealing is what keeps it on the server. A record from before DPoP, which has no such member, opens without a
 * key.
 *
 * @internal
 * @psalm-internal Clavia\Sdk
 */
final class Sealing
{
    private const int FLAGS = JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE;

    public static function sealSession(SessionKeys $keys, string $digest, Session $session): string
    {
        return $keys->seal(json_encode([
            'person' => $session->person->toClaims(),
            'sid' => $session->sid,
            'tokens' => [
                'accessToken' => $session->tokens->accessToken,
                'accessTokenExpiresAt' => $session->tokens->accessTokenExpiresAt,
                'refreshToken' => $session->tokens->refreshToken,
                'idToken' => $session->tokens->idToken,
                'scopes' => $session->tokens->scopes,
                'dpopKey' => $session->tokens->dpopKey?->privateJwk(),
            ],
            'createdAt' => $session->createdAt,
            'expiresAt' => $session->expiresAt,
            'lastSeenAt' => $session->lastSeenAt,
            'data' => $session->data,
        ], self::FLAGS), self::sessionContext($digest));
    }

    public static function openSession(SessionKeys $keys, string $digest, string $sealed): ?Session
    {
        $record = self::decode($keys->open($sealed, self::sessionContext($digest)));
        /** @var mixed $person */
        $person = $record['person'] ?? null;
        /** @var mixed $tokens */
        $tokens = $record['tokens'] ?? null;
        if ($record === null || !is_array($person) || !is_array($tokens)) {
            return null;
        }
        $sid = $record['sid'] ?? null;
        $scopes = $tokens['scopes'] ?? null;
        $refresh = $tokens['refreshToken'] ?? null;
        $createdAt = $record['createdAt'] ?? null;
        $expiresAt = $record['expiresAt'] ?? null;
        $lastSeenAt = $record['lastSeenAt'] ?? null;
        $accessToken = $tokens['accessToken'] ?? null;
        $accessTokenExpiresAt = $tokens['accessTokenExpiresAt'] ?? null;
        $idToken = $tokens['idToken'] ?? null;
        $dpopKey = self::dpopKey($tokens['dpopKey'] ?? null);
        if (
            $dpopKey === false
            || ($sid !== null && !is_string($sid))
            || !is_string($accessToken)
            || !is_int($accessTokenExpiresAt)
            || ($refresh !== null && !is_string($refresh))
            || !is_string($idToken)
            || !is_array($scopes)
            || !array_is_list($scopes)
            || !is_int($createdAt)
            || !is_int($expiresAt)
            || !is_int($lastSeenAt)
            || !array_key_exists('data', $record)
        ) {
            return null;
        }
        try {
            return Session::restore(
                Person::fromClaims($person),
                $sid,
                TokenSet::issued($accessToken, $accessTokenExpiresAt, $refresh, $idToken, $scopes, $dpopKey),
                $createdAt,
                $expiresAt,
                $lastSeenAt,
                $record['data'],
            );
        } catch (InvalidArgumentException) {
            return null;
        }
    }

    public static function sealAttempt(SessionKeys $keys, SignInAttempt $attempt): string
    {
        return $keys->seal(json_encode([
            'state' => $attempt->state,
            'nonce' => $attempt->nonce,
            'codeVerifier' => $attempt->codeVerifier,
            'returnTo' => $attempt->returnTo->path,
            'acrValues' => $attempt->acrValues,
            'maxAge' => $attempt->maxAge,
            'dpopKey' => $attempt->dpopKey?->privateJwk(),
        ], self::FLAGS), self::attemptContext($attempt->state));
    }

    public static function openAttempt(SessionKeys $keys, string $state, string $sealed): ?SignInAttempt
    {
        $record = self::decode($keys->open($sealed, self::attemptContext($state)));
        if ($record === null) {
            return null;
        }
        $nonce = $record['nonce'] ?? null;
        $verifier = $record['codeVerifier'] ?? null;
        $returnTo = $record['returnTo'] ?? null;
        $acrValues = $record['acrValues'] ?? null;
        $maxAge = $record['maxAge'] ?? null;
        $dpopKey = self::dpopKey($record['dpopKey'] ?? null);
        if (
            $dpopKey === false
            || ($record['state'] ?? null) !== $state
            || !is_string($nonce)
            || !is_string($verifier)
            || !is_string($returnTo)
            || ($acrValues !== null && !is_string($acrValues))
            || ($maxAge !== null && !is_int($maxAge))
        ) {
            return null;
        }
        try {
            $returnTo = ReturnTo::fromPath($returnTo);

            return SignInAttempt::begin($state, $nonce, $verifier, $returnTo, $acrValues, $maxAge, $dpopKey);
        } catch (InvalidArgumentException) {
            return null;
        }
    }

    /** The DPoP key a record holds, null for none, or false when what it holds is not one. */
    private static function dpopKey(mixed $jwk): DpopKey|false|null
    {
        if ($jwk === null) {
            return null;
        }
        if (!is_array($jwk)) {
            return false;
        }
        try {
            return DpopKey::fromJwk($jwk);
        } catch (InvalidArgumentException) {
            return false;
        }
    }

    private static function sessionContext(string $digest): string
    {
        return 'clavia:session:' . $digest;
    }

    private static function attemptContext(string $state): string
    {
        return 'clavia:attempt:' . $state;
    }

    /** @return array<array-key, mixed>|null */
    private static function decode(?string $json): ?array
    {
        if ($json === null) {
            return null;
        }
        try {
            /** @var mixed $value */
            $value = json_decode($json, true, 64, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return null;
        }

        return is_array($value) ? $value : null;
    }
}
