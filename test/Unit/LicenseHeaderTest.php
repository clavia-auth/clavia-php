<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit;

use PHPUnit\Framework\TestCase;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SplFileInfo;

use function dirname;
use function file_get_contents;
use function is_dir;
use function is_string;
use function str_contains;
use function str_starts_with;
use function strlen;
use function substr;

/**
 * Every PHP file starts with the header in `.docheader`, then strict types: the BSD-3 licence the
 * package is distributed under, stated where the code is read.
 */
final class LicenseHeaderTest extends TestCase
{
    public function testEveryPhpFileCarriesTheLicenseHeader(): void
    {
        $root = dirname(__DIR__, 2);
        $header = file_get_contents($root . '/.docheader');
        self::assertIsString($header);
        $expected = "<?php\n\n" . $header . "\ndeclare(strict_types=1);\n";

        $missing = [];
        foreach (['src', 'test', 'examples', 'generator', 'conformance'] as $directory) {
            if (!is_dir($root . '/' . $directory)) {
                continue;
            }
            $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root . '/' . $directory));
            /** @var SplFileInfo $file */
            foreach ($files as $file) {
                // conformance/.work holds the suite conformance/run.sh builds: not this repository's code.
                if ($file->getExtension() !== 'php' || str_contains($file->getPathname(), '/conformance/.work/')) {
                    continue;
                }
                $contents = file_get_contents($file->getPathname());
                if (!is_string($contents) || !str_starts_with($contents, $expected)) {
                    $missing[] = substr($file->getPathname(), strlen($root) + 1);
                }
            }
        }

        self::assertSame([], $missing, 'These files do not start with the header of .docheader.');
    }
}
