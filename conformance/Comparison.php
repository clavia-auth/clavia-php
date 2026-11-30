<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Conformance;

use function array_keys;
use function array_search;
use function array_unique;
use function count;
use function implode;
use function is_array;
use function is_string;
use function ksort;
use function sort;
use function str_contains;

use const SORT_STRING;

/**
 * A run compared with `conformance/baseline.json`, apart from the harness so it is tested without the suite
 * (`test/Unit/Conformance/ComparisonTest.php`), as `@clavia-auth/core`'s `conformance/compare.mjs` does.
 *
 * A baseline entry is the outcome a module must have (`PASSED`, `SKIPPED`, `FAILED`…), or, for a failure accepted
 * with its reason, `{"result": "FAILED", "reason": "…"}`: the module must then fail, and every failure the suite
 * logged for it must carry that reason. A bare `FAILED` would also hide a later failure of another kind; a pinned
 * one does not (`conformance/README.md`, _How it runs_).
 *
 * @psalm-type Entry = string|array{result: string, reason?: string}
 * @psalm-type Difference = array{name: string, expected: string, actual: string, why: string}
 */
final class Comparison
{
    /** The outcomes from best to worst: a move to the right is a regression. */
    private const array ORDER = ['PASSED', 'REVIEW', 'WARNING', 'SKIPPED', 'FAILED'];

    /**
     * The outcome a baseline entry asks for, and the reason it pins, or null.
     *
     * @return array{?string, ?string}
     */
    public static function expectation(mixed $entry): array
    {
        if (is_array($entry)) {
            /** @var mixed $result */
            $result = $entry['result'] ?? null;
            /** @var mixed $reason */
            $reason = $entry['reason'] ?? null;

            return [is_string($result) ? $result : null, is_string($reason) ? $reason : null];
        }

        return [is_string($entry) ? $entry : null, null];
    }

    /**
     * Whether a module's outcome and failures meet its baseline entry.
     *
     * @param list<string> $failures
     */
    public static function meets(mixed $entry, ?string $result, array $failures = []): bool
    {
        [$expected, $reason] = self::expectation($entry);
        if ($expected !== $result) {
            return false;
        }
        if ($reason === null) {
            return true;
        }
        if ($failures === []) {
            return false;
        }
        foreach ($failures as $failure) {
            if (!str_contains($failure, $reason)) {
                return false;
            }
        }

        return true;
    }

    /**
     * The modules whose outcome differs from the baseline, each as a row of the report: a pinned failure that now
     * fails for another reason is a difference too.
     *
     * @param array<string, mixed> $baseline
     * @param array<string, string> $results
     * @param array<string, list<string>> $failures
     * @return list<Difference>
     */
    public static function differences(array $baseline, array $results, array $failures = []): array
    {
        $names = array_unique([...array_keys($baseline), ...array_keys($results)]);
        sort($names, SORT_STRING);
        $rows = [];
        foreach ($names as $name) {
            /** @var mixed $entry */
            $entry = $baseline[$name] ?? null;
            $actual = $results[$name] ?? null;
            $failed = $failures[$name] ?? [];
            if (self::meets($entry, $actual, $failed)) {
                continue;
            }
            [$expected, $reason] = self::expectation($entry);
            $why = match (true) {
                $expected === null => 'new module',
                $actual === null => 'module gone',
                $actual === $expected => 'fails for another reason than the one accepted',
                self::rank($actual) > self::rank($expected) => 'regression',
                default => 'now better: the baseline is stale',
            };
            $rows[] = [
                'name' => $name,
                'expected' => ($expected ?? '—') . ($reason === null ? '' : ' (' . $reason . ')'),
                'actual' => $actual === null
                    ? '—'
                    : ($actual === 'FAILED' && $failed !== [] ? 'FAILED (' . implode('; ', $failed) . ')' : $actual),
                'why' => $why,
            ];
        }

        return $rows;
    }

    /**
     * The baseline to record from a run: each module's outcome, keeping a pinned reason the current baseline has
     * when the module still fails for it.
     *
     * @param array<string, mixed> $baseline
     * @param array<string, string> $results
     * @param array<string, list<string>> $failures
     * @return array<string, mixed>
     */
    public static function nextBaseline(array $baseline, array $results, array $failures = []): array
    {
        ksort($results, SORT_STRING);
        $next = [];
        foreach ($results as $name => $result) {
            /** @var mixed $entry */
            /** @var mixed $entry */
            $entry = $baseline[$name] ?? null;
            $pinned = self::expectation($entry)[1] !== null && self::meets($entry, $result, $failures[$name] ?? []);
            /** @var mixed */
            $next[$name] = $pinned ? $entry : $result;
        }

        return $next;
    }

    private static function rank(string $outcome): int
    {
        $at = array_search($outcome, self::ORDER, true);

        return $at === false ? count(self::ORDER) : $at;
    }
}
