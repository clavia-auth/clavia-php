<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit\Generator;

use Clavia\Sdk\Generator\Contract;
use Clavia\Sdk\Generator\Refused;
use Clavia\Sdk\Management\ManagementClient;
use Override;
use PHPUnit\Framework\TestCase;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SplFileInfo;

use function copy;
use function dirname;
use function file_get_contents;
use function file_put_contents;
use function is_dir;
use function json_decode;
use function mkdir;
use function rmdir;
use function str_replace;
use function sys_get_temp_dir;
use function uniqid;
use function unlink;

use const JSON_THROW_ON_ERROR;

/**
 * The committed client is what the committed document gives (clavia's `docs/design/sdks.md` §8, _Generated code_):
 * `composer check` fails when they part, as CI's `contract` job does against the release's own document.
 */
final class ContractTest extends TestCase
{
    private string $copy = '';

    #[Override]
    protected function tearDown(): void
    {
        if ($this->copy !== '' && is_dir($this->copy)) {
            $files = new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator($this->copy, RecursiveDirectoryIterator::SKIP_DOTS),
                RecursiveIteratorIterator::CHILD_FIRST,
            );
            /** @var SplFileInfo $file */
            foreach ($files as $file) {
                $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
            }
            rmdir($this->copy);
        }
    }

    public function testTheClientIsTheDocumentsOfTheStatedRelease(): void
    {
        $root = dirname(__DIR__, 3);
        $contract = Contract::inRepository($root);
        /** @var array{extra: array{clavia: array{release: string}}} $composer */
        $composer = json_decode((string) file_get_contents($root . '/composer.json'), true, 64, JSON_THROW_ON_ERROR);

        self::assertSame($composer['extra']['clavia']['release'], $contract->release);
        self::assertSame(ManagementClient::RELEASE, $contract->release);
        self::assertSame([], $contract->drift(), 'Run composer contract and commit.');
    }

    public function testADocumentThatChangedPartsFromTheClient(): void
    {
        $contract = Contract::inRepository($this->copy());
        $document = $this->copy . '/' . Contract::DOCUMENT;
        file_put_contents(
            $document,
            str_replace('summary: Create a user', 'summary: Make a user', (string) file_get_contents($document)),
        );

        self::assertSame(['src/Management/Operations/Users.php'], $contract->drift());

        $contract->write();
        self::assertSame([], $contract->drift());
        self::assertStringContainsString(
            'Make a user.',
            (string) file_get_contents($this->copy . '/src/Management/Operations/Users.php'),
        );
    }

    public function testAGeneratedFileEditedByHandPartsFromTheDocument(): void
    {
        $contract = Contract::inRepository($this->copy());
        $client = $this->copy . '/src/Management/ManagementClient.php';
        file_put_contents($client, (string) file_get_contents($client) . "\n");
        file_put_contents($this->copy . '/src/Management/Operations/Stale.php', "<?php\n");

        self::assertSame(
            ['src/Management/ManagementClient.php', 'src/Management/Operations/Stale.php'],
            $contract->drift(),
        );
    }

    public function testARepositoryThatStatesNoReleaseIsRefused(): void
    {
        $root = $this->copy();
        file_put_contents($root . '/composer.json', '{"name": "x/y"}');

        $this->expectException(Refused::class);
        Contract::inRepository($root);
    }

    /** A copy of what the contract reads: composer.json, the header, the document and the generated files. */
    private function copy(): string
    {
        $root = dirname(__DIR__, 3);
        $this->copy = sys_get_temp_dir() . '/clavia-contract-' . uniqid();
        mkdir($this->copy . '/contract', 0o777, true);
        mkdir($this->copy . '/src/Management/Operations', 0o777, true);
        foreach (['composer.json', '.docheader', Contract::DOCUMENT] as $path) {
            copy($root . '/' . $path, $this->copy . '/' . $path);
        }
        $files = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($root . '/src/Management', RecursiveDirectoryIterator::SKIP_DOTS),
        );
        /** @var SplFileInfo $file */
        foreach ($files as $file) {
            $relative = str_replace($root . '/', '', $file->getPathname());
            copy($file->getPathname(), $this->copy . '/' . $relative);
        }

        return $this->copy;
    }
}
