<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit\Application;

use Clavia\Sdk\Application\SessionKeys;
use Clavia\Sdk\Application\Settings;
use Clavia\Sdk\ClientAuthentication;
use Clavia\Sdk\Environment;
use Clavia\Sdk\Issuer;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function print_r;
use function var_export;

/** The settings of a sign-in, checked at start (clavia's `docs/design/sdks.md` §3). */
final class SettingsTest extends TestCase
{
    private const string SECRET = 'a-client-secret-never-shown';

    private static function settings(
        string $appUrl = 'https://app.example.test',
        Environment $environment = Environment::Production,
        string $clientId = 'app',
        string $secret = self::SECRET,
    ): Settings {
        return Settings::of(
            Issuer::fromUrl(
                $environment === Environment::Development ? 'http://localhost:8080' : 'https://auth.example.test',
                $environment,
            ),
            $clientId,
            $secret,
            $appUrl,
            SessionKeys::fromKeys([SessionKeys::generate()]),
        );
    }

    /** @param callable(): mixed $make */
    private static function refused(callable $make): bool
    {
        try {
            $make();
        } catch (InvalidArgumentException) {
            return true;
        }

        return false;
    }

    public function testTheDefaultsAreTheDesigns(): void
    {
        $settings = self::settings('https://App.Example.test/');

        self::assertSame('https://app.example.test', $settings->appUrl);
        self::assertSame(['openid', 'profile', 'email'], $settings->scopes);
        self::assertNull($settings->audience);
        self::assertSame(7 * 86_400, $settings->absoluteLifetime);
        self::assertSame(86_400, $settings->idleLifetime);
        self::assertSame('/auth', $settings->base);
        self::assertSame('https://app.example.test/auth/callback', $settings->redirectUri());
        self::assertSame('/', $settings->signedOutPath);
        self::assertSame('https://app.example.test/', $settings->signedOutUrl());
        self::assertSame(ClientAuthentication::ClientSecretBasic, $settings->clientAuthentication);
        self::assertTrue($settings->secureCookies());
        self::assertSame('RS256', $settings->idTokenSigningAlgorithm);
    }

    public function testAPortIsKept(): void
    {
        self::assertSame('https://app.example.test:8443', self::settings('https://app.example.test:8443')->appUrl);
    }

    public function testPlainHttpToThisMachineIsForDevelopmentAndHasNoSecureCookies(): void
    {
        $settings = self::settings('http://localhost:3000', Environment::Development);

        self::assertFalse($settings->secureCookies());
        self::assertSame('http://localhost:3000/auth/callback', $settings->redirectUri());
        self::assertTrue(self::settings('https://localhost:3000', Environment::Development)->secureCookies());
    }

    /** @return iterable<string, array{string, Environment}> */
    public static function refusedAppUrls(): iterable
    {
        yield 'plain http in production' => ['http://app.example.test', Environment::Production];
        yield 'plain http to localhost in production' => ['http://localhost:3000', Environment::Production];
        yield 'plain http to another host in development' => ['http://app.example.test', Environment::Development];
        yield 'a path' => ['https://app.example.test/reports', Environment::Production];
        yield 'a query' => ['https://app.example.test/?a=b', Environment::Production];
        yield 'an empty query' => ['https://app.example.test?', Environment::Production];
        yield 'a fragment' => ['https://app.example.test/#top', Environment::Production];
        yield 'credentials' => ['https://user:pass@app.example.test', Environment::Production];
        yield 'not a URL' => ['app.example.test', Environment::Production];
        // A browser leaves the default port out of Origin: written here, it would refuse every sign-out.
        yield 'https with its default port' => ['https://app.example.test:443', Environment::Production];
        yield 'plain http to localhost with its default port' => ['http://localhost:80', Environment::Development];
    }

    #[DataProvider('refusedAppUrls')]
    public function testTheApplicationsUrlIsItsSecureOrigin(string $appUrl, Environment $environment): void
    {
        $this->expectException(InvalidArgumentException::class);

        self::settings($appUrl, $environment);
    }

    public function testAClientIdAndASecretAreRequired(): void
    {
        self::assertTrue(self::refused(static fn (): Settings => self::settings(clientId: '')));
        self::assertTrue(self::refused(static fn (): Settings => self::settings(secret: '')));
    }

    public function testOpenidIsAlwaysAskedForOnceAndFirst(): void
    {
        self::assertSame(['openid', 'read:reports'], self::settings()->withScopes(['read:reports', 'openid'])->scopes);
        self::assertSame(['openid'], self::settings()->withScopes([])->scopes);
    }

    /** @return iterable<string, array{string}> */
    public static function notScopes(): iterable
    {
        yield 'a space' => ['openid profile'];
        yield 'a quote' => ['read"'];
        yield 'a backslash' => ['read\\'];
        yield 'empty' => [''];
        yield 'a trailing newline' => ["read\n"];
    }

    #[DataProvider('notScopes')]
    public function testAScopeIsAScopeToken(string $scope): void
    {
        $this->expectException(InvalidArgumentException::class);

        self::settings()->withScopes([$scope]);
    }

    public function testTheAbsoluteLifetimeIsFromFiveMinutesToNinetyDays(): void
    {
        self::assertSame(300, self::settings()->withAbsoluteLifetime(300)->absoluteLifetime);
        self::assertSame(90 * 86_400, self::settings()->withAbsoluteLifetime(90 * 86_400)->absoluteLifetime);
        foreach ([299, 90 * 86_400 + 1, 0, -1] as $seconds) {
            self::assertTrue(self::refused(
                static fn (): Settings => self::settings()->withAbsoluteLifetime($seconds),
            ), (string) $seconds);
        }
    }

    public function testTheIdleLifetimeIsFromAMinuteToTheAbsoluteLifetime(): void
    {
        $week = self::settings();
        self::assertSame(60, $week->withIdleLifetime(60)->idleLifetime);
        self::assertSame(7 * 86_400, $week->withIdleLifetime(7 * 86_400)->idleLifetime);
        self::assertSame(600, $week->withAbsoluteLifetime(600)->withIdleLifetime(600)->idleLifetime);
        foreach ([59, 0, -1, 7 * 86_400 + 1] as $seconds) {
            self::assertTrue(
                self::refused(static fn (): Settings => $week->withIdleLifetime($seconds)),
                (string) $seconds,
            );
        }
        self::assertTrue(self::refused(
            static fn (): Settings => $week->withAbsoluteLifetime(600)->withIdleLifetime(601),
        ));
    }

    public function testAnAbsoluteLifetimeShorterThanTheIdleLifetimeSetIsRefused(): void
    {
        $settings = self::settings()->withIdleLifetime(3_600);

        self::assertSame(3_600, $settings->withAbsoluteLifetime(3_600)->idleLifetime);
        $this->expectException(InvalidArgumentException::class);
        $settings->withAbsoluteLifetime(3_599);
    }

    public function testTheIdleLifetimeLeftAtItsDefaultIsNeverLongerThanTheAbsoluteLifetime(): void
    {
        $hour = self::settings()->withAbsoluteLifetime(3_600);

        self::assertSame(3_600, $hour->idleLifetime);
        self::assertSame(86_400, $hour->withAbsoluteLifetime(30 * 86_400)->idleLifetime);
        self::assertSame(600, $hour->withIdleLifetime(600)->withScopes(['read:reports'])->idleLifetime);
    }

    public function testTheBaseIsALocalPath(): void
    {
        self::assertSame('/account', self::settings()->withBase('/account/')->base);
        self::assertSame('/a/b', self::settings()->withBase('/a/b')->base);
        foreach (['', '/', '//evil.example', '/\\evil', 'auth', '/auth?x', '/auth#x', "/au\nth", '/a b'] as $base) {
            self::assertTrue(self::refused(static fn (): Settings => self::settings()->withBase($base)), $base);
        }
    }

    public function testTheSignedOutPathIsALocalPath(): void
    {
        $settings = self::settings()->withSignedOutPath('/goodbye?see=you');

        self::assertSame('/goodbye?see=you', $settings->signedOutPath);
        self::assertSame('https://app.example.test/goodbye?see=you', $settings->signedOutUrl());
        self::assertSame('/goodbye?see=you', $settings->withScopes(['read'])->signedOutPath);
        foreach (['', 'bye', 'https://evil.example/bye', '//evil.example', '/\\evil.example', "/by\ne"] as $path) {
            self::assertTrue(
                self::refused(static fn (): Settings => self::settings()->withSignedOutPath($path)),
                $path,
            );
        }
    }

    public function testAnAudienceIsNotEmpty(): void
    {
        $audience = 'https://reports.example.test';
        self::assertSame($audience, self::settings()->withAudience($audience)->audience);
        $this->expectException(InvalidArgumentException::class);

        self::settings()->withAudience('');
    }

    public function testTheIdTokenSigningAlgorithmIsOneTheSdkVerifies(): void
    {
        self::assertSame('ES256', self::settings()->withIdTokenSigningAlgorithm('ES256')->idTokenSigningAlgorithm);
        self::assertSame('EdDSA', self::settings()->withIdTokenSigningAlgorithm('EdDSA')->idTokenSigningAlgorithm);
    }

    /** @return iterable<string, array{string}> */
    public static function refusedAlgorithms(): iterable
    {
        yield 'no signature' => ['none'];
        yield 'a shared secret' => ['HS256'];
        yield 'one the SDK does not verify' => ['ES256K'];
        yield 'another case' => ['rs256'];
        yield 'empty' => [''];
    }

    #[DataProvider('refusedAlgorithms')]
    public function testAnyOtherIdTokenSigningAlgorithmIsRefused(string $algorithm): void
    {
        $this->expectException(InvalidArgumentException::class);

        self::settings()->withIdTokenSigningAlgorithm($algorithm);
    }

    public function testFromEnvironmentReadsTheClaviaVariables(): void
    {
        $key = SessionKeys::generate();

        $settings = Settings::fromEnvironment(Environment::Production, [
            'CLAVIA_ISSUER' => 'https://auth.example.test',
            'CLAVIA_CLIENT_ID' => 'app',
            'CLAVIA_CLIENT_SECRET' => self::SECRET,
            'CLAVIA_APP_URL' => 'https://app.example.test',
            'CLAVIA_SESSION_KEY' => $key,
        ], ClientAuthentication::ClientSecretPost);

        self::assertSame('https://auth.example.test', $settings->issuer->url);
        self::assertSame('app', $settings->clientId);
        self::assertSame(self::SECRET, $settings->secret());
        self::assertSame('https://app.example.test', $settings->appUrl);
        self::assertSame(ClientAuthentication::ClientSecretPost, $settings->clientAuthentication);
        self::assertSame('x', $settings->sessionKeys->open($settings->sessionKeys->seal('x', 'c'), 'c'));
    }

    public function testFromEnvironmentNamesTheVariableMissingButNeverASecret(): void
    {
        $variables = [
            'CLAVIA_ISSUER' => 'https://auth.example.test',
            'CLAVIA_CLIENT_ID' => 'app',
            'CLAVIA_CLIENT_SECRET' => self::SECRET,
            'CLAVIA_APP_URL' => 'https://app.example.test/with-a-path',
            'CLAVIA_SESSION_KEY' => SessionKeys::generate(),
        ];
        foreach (['CLAVIA_CLIENT_ID', 'CLAVIA_CLIENT_SECRET', 'CLAVIA_APP_URL'] as $name) {
            $missing = $variables;
            unset($missing[$name]);
            try {
                Settings::fromEnvironment(Environment::Production, $missing);
                self::fail('Refused.');
            } catch (InvalidArgumentException $error) {
                self::assertSame($name . ' is not set.', $error->getMessage());
            }
        }
        try {
            Settings::fromEnvironment(Environment::Production, $variables);
            self::fail('Refused.');
        } catch (InvalidArgumentException $error) {
            self::assertStringNotContainsString(self::SECRET, $error->getMessage());
            self::assertStringNotContainsString(self::SECRET, $error->getTraceAsString());
        }
    }

    public function testTheSecretIsNeverShown(): void
    {
        $settings = self::settings();

        self::assertStringNotContainsString(self::SECRET, print_r($settings, true));
        self::assertStringNotContainsString(self::SECRET, var_export($settings->__debugInfo(), true));
    }
}
