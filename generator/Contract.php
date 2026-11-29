<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Generator;

use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use GuzzleHttp\Client;
use JsonException;
use Symfony\Component\Yaml\Exception\ParseException;
use Symfony\Component\Yaml\Yaml;

use function basename;
use function file_get_contents;
use function file_put_contents;
use function glob;
use function in_array;
use function is_array;
use function is_dir;
use function is_string;
use function json_decode;
use function mkdir;
use function sprintf;
use function unlink;

use const JSON_THROW_ON_ERROR;

/**
 * The Management API's document in this repository, and the client written from it (clavia's `docs/design/sdks.md`
 * §8, _Generated code_). The release is `extra.clavia.release` in `composer.json`; its document is kept in
 * `contract/management-api.yaml`, and what is generated from it is committed too, so neither a build nor the tests
 * need the network. CI fetches the document of that release again, generates again, and fails when anything differs.
 *
 * Example:
 *
 * ```php
 * $contract = Contract::inRepository(dirname(__DIR__));
 * $contract->fetch();                 // composer contract -- --fetch
 * $written = $contract->write();      // composer contract
 * ```
 */
final readonly class Contract
{
    /** The document, from the repository's root. */
    public const string DOCUMENT = 'contract/management-api.yaml';

    /** Where a release's document is published: its tag in clavia-auth/clavia. */
    public const string SOURCE
        = 'https://raw.githubusercontent.com/clavia-auth/clavia/v%s/docs/openapi/management-api.yaml';

    private function __construct(public string $root, public string $release)
    {
    }

    /** @throws Refused when `composer.json` states no release */
    public static function inRepository(string $root): self
    {
        try {
            /** @var mixed $composer */
            $composer = json_decode(
                (string) file_get_contents($root . '/composer.json'),
                true,
                64,
                JSON_THROW_ON_ERROR,
            );
        } catch (JsonException $cause) {
            throw new Refused('composer.json cannot be read.', 0, $cause);
        }
        /** @var mixed $extra */
        $extra = is_array($composer) ? ($composer['extra'] ?? null) : null;
        /** @var mixed $clavia */
        $clavia = is_array($extra) ? ($extra['clavia'] ?? null) : null;
        /** @var mixed $release */
        $release = is_array($clavia) ? ($clavia['release'] ?? null) : null;
        if (!is_string($release)) {
            throw new Refused('composer.json states no Clavia release (extra.clavia.release, such as 0.6.1).');
        }

        return new self($root, $release);
    }

    /**
     * Downloads the document of the release, over https, following no redirect, into {@see Contract::DOCUMENT}.
     *
     * @throws Refused when it is not answered `200`
     */
    public function fetch(): void
    {
        $url = sprintf(self::SOURCE, $this->release);
        $response = (new Client(['allow_redirects' => false, 'http_errors' => false, 'timeout' => 30]))
            ->request(RequestMethodInterface::METHOD_GET, $url);
        if ($response->getStatusCode() !== StatusCodeInterface::STATUS_OK) {
            throw new Refused(sprintf('%s answered %d.', $url, $response->getStatusCode()));
        }
        file_put_contents($this->root . '/' . self::DOCUMENT, (string) $response->getBody());
    }

    /**
     * What the generator writes from the document, by path from the root.
     *
     * @return array<string, string>
     * @throws Refused
     */
    public function files(): array
    {
        try {
            /** @var mixed $document */
            $document = Yaml::parseFile($this->root . '/' . self::DOCUMENT);
        } catch (ParseException $cause) {
            throw new Refused(sprintf('%s is not YAML: %s', self::DOCUMENT, $cause->getMessage()), 0, $cause);
        }
        if (!is_array($document)) {
            throw new Refused(sprintf('%s is not an OpenAPI document.', self::DOCUMENT));
        }

        $header = (string) file_get_contents($this->root . '/.docheader');

        return (new ManagementGenerator($document, $this->release, $header))->files();
    }

    /**
     * Writes {@see Contract::files()}, and removes an operations class the document no longer has.
     *
     * @return list<string> the paths written
     * @throws Refused
     */
    public function write(): array
    {
        $files = $this->files();
        $operations = $this->root . '/' . ManagementGenerator::DIRECTORY . '/Operations';
        if (!is_dir($operations)) {
            mkdir($operations, 0o777, true);
        }
        foreach (self::operations($operations) as $existing) {
            if (!isset($files[ManagementGenerator::DIRECTORY . '/Operations/' . basename($existing)])) {
                unlink($existing);
            }
        }
        $written = [];
        foreach ($files as $path => $contents) {
            file_put_contents($this->root . '/' . $path, $contents);
            $written[] = $path;
        }

        return $written;
    }

    /** @return list<string> the operations classes in \$directory */
    private static function operations(string $directory): array
    {
        $files = glob($directory . '/*.php');

        return $files === false ? [] : $files;
    }

    /**
     * The generated files that differ from what the document gives, or that it no longer gives.
     *
     * @return list<string>
     * @throws Refused
     */
    public function drift(): array
    {
        $files = $this->files();
        $differ = [];
        foreach ($files as $path => $contents) {
            if (@file_get_contents($this->root . '/' . $path) !== $contents) {
                $differ[] = $path;
            }
        }
        $operations = $this->root . '/' . ManagementGenerator::DIRECTORY . '/Operations';
        foreach (self::operations($operations) as $existing) {
            $path = ManagementGenerator::DIRECTORY . '/Operations/' . basename($existing);
            if (!isset($files[$path]) && !in_array($path, $differ, true)) {
                $differ[] = $path;
            }
        }

        return $differ;
    }
}
