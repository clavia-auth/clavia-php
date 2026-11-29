<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit;

use Clavia\Sdk\Api\ProtectedResourceMetadata;
use Clavia\Sdk\Api\Requirements;
use Clavia\Sdk\Api\TokenRefusal;
use Clavia\Sdk\Api\TokenRefused;
use Clavia\Sdk\Api\Verifier;
use Clavia\Sdk\Application\Handle;
use Clavia\Sdk\Discovery;
use Clavia\Sdk\InMemoryReplayCache;
use Clavia\Sdk\Internal\Base64Url;
use Clavia\Sdk\Issuer;
use Clavia\Sdk\Test\Unit\Fake\FakeHttpClient;
use InvalidArgumentException;
use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SplFileInfo;

use function dirname;
use function file_get_contents;
use function preg_match_all;
use function str_contains;

/**
 * In PCRE, `$` also matches before a final newline, so `/^[…]+$/` lets `"value\n"` through. Every check that says
 * "these characters, nothing else" is anchored to the true end of the string (`D`), and refuses a trailing newline.
 */
final class AnchoredPatternsTest extends TestCase
{
    public function testNoPatternInSrcEndsWithADollarThatLetsANewlineThrough(): void
    {
        $loose = [];
        $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(dirname(__DIR__, 2) . '/src'));
        /** @var SplFileInfo $file */
        foreach ($files as $file) {
            if ($file->getExtension() !== 'php') {
                continue;
            }
            $source = (string) file_get_contents($file->getPathname());
            // A pattern anchored at both ends: '/^…$/flags' or '#^…$#flags'.
            preg_match_all('~\'([/#])\^[^\']*\$\1([a-zA-Z]*)\'~', $source, $matches);
            foreach ($matches[2] as $i => $flags) {
                if (!str_contains($flags, 'D')) {
                    $loose[] = $file->getFilename() . ': ' . $matches[0][$i];
                }
            }
        }

        self::assertSame([], $loose, 'These patterns end with $ but not D: a trailing newline gets through.');
    }

    public function testBase64UrlRefusesATrailingNewline(): void
    {
        self::assertNull(Base64Url::decode("AAAA\n"));
        self::assertSame("\0\0\0", Base64Url::decode('AAAA'));
    }

    public function testAHandleRefusesATrailingNewline(): void
    {
        $handle = Handle::new();

        self::assertNull(Handle::fromCookie($handle->value . "\n"));
        self::assertNotNull(Handle::fromCookie($handle->value));
    }

    public function testRequirementsRefuseAScopeOrAnAcrValueWithATrailingNewline(): void
    {
        foreach (
            [
                static fn (): Requirements => Requirements::scopes("read:reports\n"),
                static fn (): Requirements => Requirements::none()->withAcr("urn:clavia:mfa\n"),
            ] as $requirements
        ) {
            try {
                $requirements();
                self::fail('A value with a trailing newline was accepted.');
            } catch (InvalidArgumentException $refused) {
                self::assertStringContainsString('printable ASCII', $refused->getMessage());
            }
        }
    }

    public function testTheMetadataRefusesAScopeWithATrailingNewline(): void
    {
        $factory = new Psr17Factory();

        $this->expectException(InvalidArgumentException::class);

        $verifier = $this->verifier('https://reports.example.com');

        new ProtectedResourceMetadata($verifier, ["read:reports\n"], $factory, $factory);
    }

    public function testAnAudienceWithATrailingNewlineIsNotTakenAsTheResource(): void
    {
        // Written, quoted, into every challenge: it must hold nothing but what may be quoted.
        $verifier = $this->verifier("https://reports.example.com/v2\n");

        self::assertSame('https://reports.example.com', $verifier->resource());
    }

    public function testATokenWithATrailingNewlineIsABadRequest(): void
    {
        // PSR-7 implementations refuse a header value with a newline; the parser refuses it whatever they do.
        $request = $this->createStub(ServerRequestInterface::class);
        $request->method('getHeader')->willReturnCallback(
            static fn (string $name): array => $name === 'Authorization' ? ["Bearer abc.def.ghi\n"] : [],
        );

        try {
            $this->verifier('https://reports.example.com')->verify($request);
            self::fail('A token with a trailing newline was read.');
        } catch (TokenRefused $refused) {
            self::assertSame(TokenRefusal::InvalidRequest, $refused->reason);
        }
    }

    private function verifier(string $audience): Verifier
    {
        $factory = new Psr17Factory();
        $discovery = new Discovery(
            Issuer::fromUrl('https://auth.example.com'),
            new FakeHttpClient(),
            $factory,
            $factory,
        );

        $replays = InMemoryReplayCache::forDevelopment();

        return new Verifier($discovery, $audience, 'https://reports.example.com', $replays);
    }
}
