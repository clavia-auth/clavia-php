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
use Clavia\Sdk\Issuer;
use Clavia\Sdk\IssuerProblem;
use Clavia\Sdk\IssuerUnavailable;
use Clavia\Sdk\KeySet;
use Clavia\Sdk\Test\Unit\Fake\ArrayCache;
use Clavia\Sdk\Test\Unit\Fake\FakeClock;
use Clavia\Sdk\Test\Unit\Fake\FakeHttpClient;
use Clavia\Sdk\Test\Unit\Fake\RecordingLogger;
use Fig\Http\Message\StatusCodeInterface;
use Nyholm\Psr7\Factory\Psr17Factory;
use Override;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\SimpleCache\CacheInterface;

use function is_array;

final class KeySetTest extends TestCase
{
    private const string ISSUER = 'https://auth.example.com';
    private const string WELL_KNOWN = 'https://auth.example.com/.well-known/openid-configuration';
    private const string JWKS = 'https://auth.example.com/.well-known/jwks.json';

    private FakeHttpClient $http;
    private FakeClock $clock;
    private RecordingLogger $logger;

    #[Override]
    protected function setUp(): void
    {
        $this->http = new FakeHttpClient();
        $this->clock = new FakeClock();
        $this->logger = new RecordingLogger();
        $this->http->answer(
            self::WELL_KNOWN,
            $this->http->json(['issuer' => self::ISSUER, 'jwks_uri' => self::JWKS]),
        );
    }

    public function testAKeyIsPickedByKid(): void
    {
        $this->http->answer(self::JWKS, $this->http->json(['keys' => [self::key('a'), self::key('b')]]));

        $key = $this->keys()->key('b');

        self::assertNotNull($key);
        self::assertSame('b', $key->get('kid'));
        self::assertSame('EC', $key->get('kty'));
    }

    public function testTheSetIsKeptAndFetchedAgainOnceStale(): void
    {
        $this->http->answer(self::JWKS, $this->http->json(['keys' => [self::key('a')]]));
        $keys = $this->keys();

        $keys->key('a');
        $this->clock->advance(KeySet::FRESH_SECONDS - 1);
        $keys->key('a');
        self::assertSame(1, $this->http->sent(self::JWKS));

        $this->clock->advance(1);
        $keys->key('a');
        self::assertSame(2, $this->http->sent(self::JWKS));
    }

    public function testAnUnknownKidFetchesTheSetAgainAtMostOnceAMinute(): void
    {
        $this->http->answer(self::JWKS, $this->http->json(['keys' => [self::key('a')]]));
        $keys = $this->keys();
        $keys->key('a');
        $this->clock->advance(KeySet::REFETCH_SECONDS);

        self::assertNull($keys->key('unknown'));
        self::assertSame(2, $this->http->sent(self::JWKS));

        for ($i = 0; $i < 100; ++$i) {
            self::assertNull($keys->key('made-up-' . $i));
        }
        $this->clock->advance(KeySet::REFETCH_SECONDS - 1);
        self::assertNull($keys->key('unknown'));
        self::assertSame(2, $this->http->sent(self::JWKS));

        $this->clock->advance(1);
        self::assertNull($keys->key('unknown'));
        self::assertSame(3, $this->http->sent(self::JWKS));
    }

    public function testAnUnknownKidRightAfterAFetchIsRefusedWithoutAnother(): void
    {
        $this->http->answer(self::JWKS, $this->http->json(['keys' => [self::key('a')]]));

        self::assertNull($this->keys()->key('unknown'));
        self::assertSame(1, $this->http->sent(self::JWKS));
    }

    public function testAKeyRotatedInIsFoundByTheRefetch(): void
    {
        $this->http->answer(
            self::JWKS,
            $this->http->json(['keys' => [self::key('old')]]),
            $this->http->json(['keys' => [self::key('old'), self::key('new')]]),
        );
        $keys = $this->keys();
        $keys->key('old');
        $this->clock->advance(KeySet::REFETCH_SECONDS);

        self::assertSame('new', $keys->key('new')?->get('kid'));
        self::assertSame(2, $this->http->sent(self::JWKS));
    }

    public function testTheLimitHoldsAcrossProcessesSharingTheCache(): void
    {
        $this->http->answer(self::JWKS, $this->http->json(['keys' => [self::key('a')]]));
        $cache = new ArrayCache();

        $this->keys($cache)->key('a');
        self::assertNull($this->keys($cache)->key('unknown'));
        self::assertSame('a', $this->keys($cache)->key('a')?->get('kid'));

        self::assertSame(1, $this->http->sent(self::JWKS));
        self::assertSame(1, $this->http->sent(self::WELL_KNOWN));
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function dropped(): iterable
    {
        yield 'an encryption key' => [['use' => 'enc'] + self::key('dropped')];
        yield 'a use that is not a string' => [['use' => ['sig']] + self::key('dropped')];
        yield 'a private EC key' => [['d' => 'c2VjcmV0'] + self::key('dropped')];
        yield 'a private RSA key' => [[
            'kty' => 'RSA',
            'kid' => 'dropped',
            'n' => 'bW9kdWx1cw',
            'e' => 'AQAB',
            'p' => 'c2VjcmV0',
            'q' => 'c2VjcmV0',
        ]];
        yield 'a symmetric key' => [['kty' => 'oct', 'kid' => 'dropped', 'alg' => 'HS256']];
        yield 'a symmetric key with its secret' => [['kty' => 'oct', 'kid' => 'dropped', 'k' => 'c2VjcmV0']];
        yield 'a key with no kty' => [['kid' => 'dropped', 'x' => 'eA']];
        yield 'a kid that is not a string' => [['kid' => 7] + self::key('dropped')];
        yield 'an empty kid' => [['kid' => ''] + self::key('dropped')];
    }

    /** @param array<string, mixed> $key */
    #[DataProvider('dropped')]
    public function testOnlyPublicSigningKeysAreKept(array $key): void
    {
        $this->http->answer(self::JWKS, $this->http->json(['keys' => [$key, self::key('kept'), 'not a key']]));
        $keys = $this->keys();

        self::assertNull($keys->key('dropped'));
        self::assertSame('kept', $keys->key('kept')?->get('kid'));
    }

    public function testAKeyWithoutUseIsASigningKey(): void
    {
        $key = self::key('a');
        unset($key['use']);
        $this->http->answer(self::JWKS, $this->http->json(['keys' => [$key]]));

        self::assertSame('a', $this->keys()->key('a')?->get('kid'));
    }

    public function testAKidTwoKeysShareIsRefused(): void
    {
        $this->http->answer(
            self::JWKS,
            $this->http->json(['keys' => [self::key('twice'), ['x' => 'b3RoZXI'] + self::key('twice')]]),
        );

        self::assertNull($this->keys()->key('twice'));
    }

    public function testTheOnlyKeyIsTheSetsOneSigningKey(): void
    {
        // An encryption key is not a signing key: the set still holds one.
        $this->http->answer(
            self::JWKS,
            $this->http->json(['keys' => [self::key('a'), ['use' => 'enc'] + self::key('e')]]),
        );

        self::assertSame('a', $this->keys()->onlyKeyFor('ES256')?->get('kid'));
    }

    public function testAKeyWithoutKidIsTheOnlyKeyAndIsNeverPickedByKid(): void
    {
        $key = self::key('unused');
        unset($key['kid']);
        $this->http->answer(self::JWKS, $this->http->json(['keys' => [$key]]));
        $keys = $this->keys();

        self::assertSame('EC', $keys->onlyKeyFor('ES256')?->get('kty'));
        self::assertFalse($keys->onlyKeyFor('ES256')?->has('kid'));
        self::assertNull($keys->key(''));
    }

    public function testKeysForOtherAlgorithmsDoNotCount(): void
    {
        // The suite's kid-absent-single-jwks: one signing key of each type, none with a kid.
        $ec = self::key('unused');
        unset($ec['kid'], $ec['alg']);
        $rsa = ['kty' => 'RSA', 'n' => 'bW9kdWx1cw', 'e' => 'AQAB', 'use' => 'sig'];
        $ed25519 = ['kty' => 'OKP', 'crv' => 'Ed25519', 'x' => 'eA', 'use' => 'sig'];
        $this->http->answer(self::JWKS, $this->http->json(['keys' => [$rsa, $ec, $ed25519]]));
        $keys = $this->keys();

        self::assertSame('RSA', $keys->onlyKeyFor('RS256')?->get('kty'));
        self::assertSame('EC', $keys->onlyKeyFor('ES256')?->get('kty'));
        // An Ed25519 key without alg is for both names of its one algorithm (RFC 9864 §5).
        self::assertSame('OKP', $keys->onlyKeyFor('Ed25519')?->get('kty'));
        self::assertSame('OKP', $keys->onlyKeyFor('EdDSA')?->get('kty'));
        // An RSA key without alg is for RS256 alone: a header asking for PS256 finds none.
        self::assertNull($keys->onlyKeyFor('PS256'));
        self::assertNull($keys->onlyKeyFor('ES384'));
        self::assertNull($keys->onlyKeyFor('none'));
    }

    public function testAKeysOwnAlgDecidesWhichAlgorithmItIsFor(): void
    {
        $rsa = ['kty' => 'RSA', 'n' => 'bW9kdWx1cw', 'e' => 'AQAB', 'alg' => 'PS256', 'kid' => 'pss'];
        $this->http->answer(self::JWKS, $this->http->json(['keys' => [$rsa]]));
        $keys = $this->keys();

        self::assertSame('pss', $keys->onlyKeyFor('PS256')?->get('kid'));
        self::assertNull($keys->onlyKeyFor('RS256'));
    }

    public function testThereIsNoOnlyKeyInASetOfSeveral(): void
    {
        $this->http->answer(self::JWKS, $this->http->json(['keys' => [self::key('a'), self::key('b')]]));

        self::assertNull($this->keys()->onlyKeyFor('ES256'));
    }

    public function testThereIsNoOnlyKeyInAnEmptySet(): void
    {
        $this->http->answer(self::JWKS, $this->http->json(['keys' => []]));

        self::assertNull($this->keys()->onlyKeyFor('ES256'));
    }

    public function testASetOfSeveralIsFetchedAgainAtMostOnceAMinuteForTheOnlyKey(): void
    {
        $this->http->answer(
            self::JWKS,
            $this->http->json(['keys' => [self::key('old'), self::key('new')]]),
            $this->http->json(['keys' => [self::key('new')]]),
        );
        $keys = $this->keys();

        self::assertNull($keys->onlyKeyFor('ES256'));
        self::assertNull($keys->onlyKeyFor('ES256'));
        self::assertSame(1, $this->http->sent(self::JWKS));

        $this->clock->advance(KeySet::REFETCH_SECONDS);
        self::assertSame('new', $keys->onlyKeyFor('ES256')?->get('kid'));
        self::assertSame(2, $this->http->sent(self::JWKS));
    }

    public function testKnownKeysAreUsedWithinTheHour(): void
    {
        $this->http->answer(self::JWKS, $this->http->json(['keys' => [self::key('a')]]));
        $keys = $this->keys();
        $keys->key('a');
        $this->clock->advance(KeySet::KNOWN_SECONDS - 1);

        self::assertSame('a', $keys->known()->key('a')?->get('kid'));
        self::assertSame('a', $keys->known()->onlyKeyFor('ES256')?->get('kid'));
        self::assertSame(1, $this->http->sent(self::JWKS));
        self::assertSame(1, $this->http->sent(self::WELL_KNOWN));

        // The set itself still fetches a stale set again.
        $keys->key('a');
        self::assertSame(2, $this->http->sent(self::JWKS));
    }

    public function testKnownKeysFetchAKeyNoneHeldIsAtMostOnceAMinute(): void
    {
        $this->http->answer(
            self::JWKS,
            $this->http->json(['keys' => [self::key('old')]]),
            $this->http->json(['keys' => [self::key('old'), self::key('new')]]),
        );
        $known = $this->keys()->known();
        $known->key('old');

        self::assertNull($known->key('new'));
        self::assertSame(1, $this->http->sent(self::JWKS));

        $this->clock->advance(KeySet::REFETCH_SECONDS);
        self::assertSame('new', $known->key('new')?->get('kid'));
        self::assertSame(2, $this->http->sent(self::JWKS));
    }

    public function testKnownKeysWithNothingHeldFetchTheSet(): void
    {
        $this->http->answer(self::JWKS, $this->http->json(['keys' => [self::key('a')]]));

        self::assertSame('a', $this->keys()->known()->key('a')?->get('kid'));
        self::assertSame(1, $this->http->sent(self::JWKS));
    }

    public function testKnownKeysAreFetchedAgainPastAnHour(): void
    {
        // An hour, not the day kept for outages: a key the issuer withdrew is not trusted for a day.
        $this->http->answer(self::JWKS, $this->http->json(['keys' => [self::key('a')]]));
        $keys = $this->keys();
        $keys->key('a');
        $this->clock->advance(KeySet::KNOWN_SECONDS);

        $keys->known()->key('a');

        self::assertSame(2, $this->http->sent(self::JWKS));
    }

    public function testARedirectFromTheKeysIsAFailure(): void
    {
        $this->http->answer(
            self::JWKS,
            $this->http->raw('', ['Location' => 'https://evil.example.com/jwks'], StatusCodeInterface::STATUS_FOUND),
        );

        $error = $this->failure($this->keys());

        self::assertSame('jwks_uri', $error->endpoint);
        self::assertSame(IssuerProblem::Redirected, $error->problem);
        self::assertSame(1, $this->http->sent(self::JWKS));
    }

    public function testASetWithoutKeysIsMalformed(): void
    {
        $this->http->answer(self::JWKS, $this->http->json(['keys' => ['a' => self::key('a')]]));

        $error = $this->failure($this->keys());

        self::assertSame(IssuerProblem::Malformed, $error->problem);
        self::assertSame([
            'endpoint' => 'jwks_uri',
            'problem' => 'malformed',
            'status' => null,
        ], $this->logger->lines[0]['context']);
    }

    public function testWithNoKeyHeldAFailureIsThrownThenTheIssuerIsLeftAMinute(): void
    {
        $this->http->answer(
            self::JWKS,
            $this->http->raw('', status: StatusCodeInterface::STATUS_BAD_GATEWAY),
            $this->http->json(['keys' => [self::key('a')]]),
        );
        $keys = $this->keys();

        self::assertSame(IssuerProblem::UnexpectedStatus, $this->failure($keys)->problem);
        self::assertSame(IssuerProblem::Throttled, $this->failure($keys)->problem);
        self::assertSame(1, $this->http->sent(self::JWKS));

        $this->clock->advance(KeySet::REFETCH_SECONDS);
        self::assertSame('a', $keys->key('a')?->get('kid'));
        self::assertSame(2, $this->http->sent(self::JWKS));
    }

    public function testWhenTheIssuerFailsTheKeysHeldAreStillUsed(): void
    {
        $this->http->answer(
            self::JWKS,
            $this->http->json(['keys' => [self::key('a')]]),
            $this->http->failure(),
        );
        $keys = $this->keys();
        $keys->key('a');
        $this->clock->advance(KeySet::FRESH_SECONDS);

        self::assertSame('a', $keys->key('a')?->get('kid'));
        self::assertNull($keys->key('unknown'));
        self::assertSame(2, $this->http->sent(self::JWKS));
        self::assertCount(1, $this->logger->lines);
    }

    public function testKeysHeldThroughAnOutageAreUsedADayAtMost(): void
    {
        $this->http->answer(
            self::JWKS,
            $this->http->json(['keys' => [self::key('a')]]),
            $this->http->failure(),
        );
        $cache = new ArrayCache();
        $this->keys($cache)->key('a');

        // The issuer stays down: every minute a process tries again, and uses the keys it holds meanwhile.
        for ($elapsed = 0; $elapsed < 86_400 - KeySet::REFETCH_SECONDS; $elapsed += KeySet::REFETCH_SECONDS) {
            $this->clock->advance(KeySet::REFETCH_SECONDS);
            self::assertSame('a', $this->keys($cache)->key('a')?->get('kid'));
        }
        $this->clock->advance(KeySet::REFETCH_SECONDS);

        self::assertSame(IssuerProblem::Unreachable, $this->failure($this->keys($cache))->problem);
    }

    public function testACacheEntryIsHeldToTheSameRules(): void
    {
        $this->http->answer(self::JWKS, $this->http->json(['keys' => [self::key('a')]]));
        $cache = new ArrayCache();
        $this->keys($cache)->key('a');
        /** @var mixed $value */
        foreach ($cache->values as $name => $value) {
            if (is_array($value) && isset($value['keys'])) {
                $cache->values[$name] = ['keys' => [['use' => 'enc'] + self::key('a')]] + $value;
            }
        }

        self::assertNull($this->keys($cache)->key('a'));
    }

    /** @return array<string, mixed> */
    private static function key(string $kid): array
    {
        return [
            'kty' => 'EC',
            'crv' => 'P-256',
            'x' => 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
            'y' => 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
            'kid' => $kid,
            'alg' => 'ES256',
            'use' => 'sig',
        ];
    }

    private function keys(?CacheInterface $cache = null): KeySet
    {
        return (new Discovery(
            Issuer::fromUrl(self::ISSUER),
            $this->http,
            new Psr17Factory(),
            new Psr17Factory(),
            $cache,
            $this->clock,
            $this->logger,
        ))->keys();
    }

    private function failure(KeySet $keys): IssuerUnavailable
    {
        try {
            $keys->key('a');
        } catch (IssuerUnavailable $error) {
            return $error;
        }
        self::fail('A key was read.');
    }
}
