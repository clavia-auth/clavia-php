<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit\Conformance;

use Clavia\Sdk\Conformance\Comparison;
use PHPUnit\Framework\TestCase;

use function array_map;

/**
 * The comparison of a conformance run with its baseline (conformance/README.md), without the suite: the same cases as
 * `@clavia-auth/core`'s `test/conformance/compare.test.ts`.
 */
final class ComparisonTest extends TestCase
{
    private const string STATE = 'Illegal test state change: FINISHED -> RUNNING';
    private const array PINNED = ['result' => 'FAILED', 'reason' => self::STATE];

    public function testAPlainOutcomeIsMetByItsResultAlone(): void
    {
        self::assertTrue(Comparison::meets('PASSED', 'PASSED'));
        self::assertTrue(Comparison::meets('FAILED', 'FAILED', ['anything']));
        self::assertFalse(Comparison::meets('PASSED', 'FAILED'));
        self::assertFalse(Comparison::meets(null, 'PASSED'));
    }

    public function testAPinnedFailureIsMetOnlyWhenEveryFailureCarriesItsReason(): void
    {
        self::assertTrue(Comparison::meets(self::PINNED, 'FAILED', [self::STATE]));
        self::assertTrue(Comparison::meets(self::PINNED, 'FAILED', ['Error: ' . self::STATE]));
        $another = 'The ID token\'s signature is invalid';
        self::assertFalse(Comparison::meets(self::PINNED, 'FAILED', [self::STATE, $another]));
        self::assertFalse(Comparison::meets(self::PINNED, 'FAILED', ['The ID token\'s signature is invalid']));
        self::assertFalse(Comparison::meets(self::PINNED, 'FAILED', []));
        self::assertFalse(Comparison::meets(self::PINNED, 'PASSED', []));
    }

    public function testAPinnedFailureForAnotherReasonAndOneThatNowPassesAreDifferences(): void
    {
        $rows = Comparison::differences(
            ['a' => self::PINNED, 'b' => self::PINNED, 'c' => 'PASSED'],
            ['a' => 'FAILED', 'b' => 'PASSED', 'c' => 'PASSED'],
            ['a' => ['Read timed out']],
        );

        self::assertSame([
            ['a', 'fails for another reason than the one accepted'],
            ['b', 'now better: the baseline is stale'],
        ], array_map(static fn (array $row): array => [$row['name'], $row['why']], $rows));
        self::assertSame('FAILED (' . self::STATE . ')', $rows[0]['expected']);
        self::assertSame('FAILED (Read timed out)', $rows[0]['actual']);
    }

    public function testNewGoneAndWorseModulesAreDifferences(): void
    {
        $rows = Comparison::differences(
            ['gone' => 'PASSED', 'worse' => 'PASSED', 'same' => 'SKIPPED'],
            ['worse' => 'FAILED', 'fresh' => 'PASSED', 'same' => 'SKIPPED'],
        );

        self::assertSame([
            ['fresh', 'new module'],
            ['gone', 'module gone'],
            ['worse', 'regression'],
        ], array_map(static fn (array $row): array => [$row['name'], $row['why']], $rows));
    }

    public function testARecordedBaselineKeepsAPinnedReasonOnlyWhileItHolds(): void
    {
        self::assertSame(
            ['a' => self::PINNED, 'b' => 'PASSED'],
            Comparison::nextBaseline(
                ['a' => self::PINNED, 'b' => 'FAILED'],
                ['b' => 'PASSED', 'a' => 'FAILED'],
                ['a' => [self::STATE]],
            ),
        );
        self::assertSame(
            ['a' => 'FAILED'],
            Comparison::nextBaseline(['a' => self::PINNED], ['a' => 'FAILED'], ['a' => ['Read timed out']]),
        );
    }
}
