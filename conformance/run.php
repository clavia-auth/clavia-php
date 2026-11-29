<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

// The OpenID Foundation relying-party plans against examples/app (conformance/README.md); conformance/run.sh starts
// the suite and runs this:
//
//     php conformance/run.php --baseline conformance/baseline.json --out conformance/.work/report
//         [--write-baseline] [--only <a part of a plan's name>]
//
// Exits 0 when every module has its baseline outcome, 1 when one differs, 2 when the run itself failed.

use Clavia\Sdk\Conformance\Harness;

require __DIR__ . '/../vendor/autoload.php';

$arguments = $argv;
/** The value after \$name on the command line, or null. */
$option = static function (string $name) use ($arguments): ?string {
    foreach ($arguments as $at => $argument) {
        if ($argument === $name) {
            return $arguments[$at + 1] ?? null;
        }
    }

    return null;
};

try {
    exit(Harness::fromEnvironment($option('--out') ?? __DIR__ . '/.work/report')->run(
        $option('--baseline') ?? __DIR__ . '/baseline.json',
        in_array('--write-baseline', $arguments, true),
        // Some plans alone, by a part of their name (to iterate on the harness): the baseline is not compared then.
        $option('--only'),
    ));
} catch (Throwable $error) {
    fwrite(STDERR, $error::class . ': ' . $error->getMessage() . "\n");
    exit(2);
}
