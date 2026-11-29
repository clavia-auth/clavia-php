<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit;

use Clavia\Sdk\Environment;
use Clavia\Sdk\Issuer;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class IssuerTest extends TestCase
{
    public function testAnHttpsIssuerIsKeptExactlyAsGiven(): void
    {
        $issuer = Issuer::fromUrl('https://auth.example.com/tenant/');

        self::assertSame('https://auth.example.com/tenant/', $issuer->url);
        self::assertSame(Environment::Production, $issuer->environment);
        self::assertSame(
            'https://auth.example.com/tenant/.well-known/openid-configuration',
            $issuer->discoveryUrl(),
        );
        self::assertSame(
            'https://auth.example.com/.well-known/openid-configuration',
            Issuer::fromUrl('https://auth.example.com')->discoveryUrl(),
        );
    }

    /** @return iterable<string, array{string}> */
    public static function loopback(): iterable
    {
        yield 'localhost' => ['http://localhost:8080'];
        yield '127.0.0.1' => ['http://127.0.0.1:8080'];
        yield '[::1]' => ['http://[::1]:8080'];
    }

    #[DataProvider('loopback')]
    public function testPlainHttpToThisMachineIsAcceptedInDevelopmentOnly(string $url): void
    {
        self::assertSame($url, Issuer::fromUrl($url, Environment::Development)->url);

        $this->expectException(InvalidArgumentException::class);
        Issuer::fromUrl($url);
    }

    /** @return iterable<string, array{string}> */
    public static function refused(): iterable
    {
        yield 'not a URL' => ['auth.example.com'];
        yield 'empty' => [''];
        yield 'plain http elsewhere' => ['http://auth.example.com'];
        yield 'another scheme' => ['ftp://auth.example.com'];
        yield 'an upper-case scheme' => ['HTTPS://auth.example.com'];
        yield 'a query' => ['https://auth.example.com/?tenant=a'];
        yield 'a fragment' => ['https://auth.example.com/#a'];
        yield 'credentials' => ['https://user:secret@auth.example.com'];
    }

    #[DataProvider('refused')]
    public function testAnythingElseIsRefused(string $url): void
    {
        try {
            Issuer::fromUrl($url, Environment::Development);
            self::fail('The issuer was accepted.');
        } catch (InvalidArgumentException $error) {
            self::assertStringNotContainsString('secret', $error->getMessage());
        }
    }

    public function testPlainHttpElsewhereIsRefusedInDevelopmentToo(): void
    {
        $this->expectException(InvalidArgumentException::class);

        Issuer::fromUrl('http://auth.example.com', Environment::Development);
    }

    public function testTheEnvironmentIsReadByItsNamedConstructor(): void
    {
        $issuer = Issuer::fromEnvironment(variables: ['CLAVIA_ISSUER' => 'https://auth.example.com']);

        self::assertSame('https://auth.example.com', $issuer->url);
        self::assertSame(
            Environment::Development,
            Issuer::fromEnvironment(Environment::Development, ['CLAVIA_ISSUER' => 'http://localhost'])->environment,
        );
    }

    public function testAMissingVariableIsRefused(): void
    {
        try {
            Issuer::fromEnvironment(variables: ['CLAVIA_ISSUER' => '']);
            self::fail('An empty variable was accepted.');
        } catch (InvalidArgumentException $error) {
            self::assertSame('CLAVIA_ISSUER is not set.', $error->getMessage());
        }
    }

    public function testTheVariableIsHeldToTheSameRules(): void
    {
        $this->expectException(InvalidArgumentException::class);

        Issuer::fromEnvironment(variables: ['CLAVIA_ISSUER' => 'http://auth.example.com']);
    }

    public function testItPermitsHttpsEndpointsAndLoopbackOnesInDevelopment(): void
    {
        $production = Issuer::fromUrl('https://auth.example.com');
        $development = Issuer::fromUrl('http://localhost:8080', Environment::Development);

        self::assertTrue($production->permits('https://keys.example.com/jwks?v=2'));
        self::assertFalse($production->permits('http://localhost:8080/jwks'));
        self::assertFalse($production->permits('https://user:pass@auth.example.com/jwks'));
        self::assertFalse($production->permits('https://auth.example.com/jwks#a'));
        self::assertFalse($production->permits('/jwks'));
        self::assertTrue($development->permits('http://localhost:8080/jwks'));
        self::assertFalse($development->permits('http://auth.example.com/jwks'));
    }
}
