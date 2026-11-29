<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit\Api;

use Clavia\Sdk\Api\Requirements;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class RequirementsTest extends TestCase
{
    public function testTheyAreBuiltUp(): void
    {
        $requirements = Requirements::scopes('read:reports', 'export:reports')
            ->withAcr('urn:clavia:mfa')
            ->withMaxAge(300);

        self::assertSame(['read:reports', 'export:reports'], $requirements->scopes);
        self::assertSame(['urn:clavia:mfa'], $requirements->acr);
        self::assertSame(300, $requirements->maxAge);
        self::assertSame([], Requirements::none()->scopes);
        self::assertNull(Requirements::none()->maxAge);
    }

    /** @return iterable<string, array{callable(): Requirements}> */
    public static function refused(): iterable
    {
        yield 'a scope with a space' => [static fn (): Requirements => Requirements::scopes('read reports')];
        yield 'an empty scope' => [static fn (): Requirements => Requirements::scopes('')];
        yield 'a scope with a quote' => [static fn (): Requirements => Requirements::scopes('read"')];
        yield 'a scope with a backslash' => [static fn (): Requirements => Requirements::scopes('read\\')];
        yield 'a scope outside ASCII' => [static fn (): Requirements => Requirements::scopes('lire:rapports-é')];
        yield 'no acr value' => [static fn (): Requirements => Requirements::none()->withAcr()];
        yield 'an acr value that would break the challenge' => [
            static fn (): Requirements => Requirements::none()->withAcr('mfa", error="none'),
        ];
        yield 'a negative max age' => [static fn (): Requirements => Requirements::none()->withMaxAge(-1)];
    }

    /** @param callable(): Requirements $requirements */
    #[DataProvider('refused')]
    public function testWhatCouldNotBeChallengedIsRefused(callable $requirements): void
    {
        $this->expectException(InvalidArgumentException::class);

        $requirements();
    }
}
