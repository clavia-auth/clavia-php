<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Generator;

use RuntimeException;

/**
 * The document asks for what the generator cannot write as PHP a person would: it stops rather than guess, naming
 * where (an operation, a schema) and what.
 *
 * Example:
 *
 * ```php
 * try {
 *     $files = (new ManagementGenerator($document, '0.6.1', $header))->files();
 * } catch (Refused $refused) {
 *     fwrite(STDERR, $refused->getMessage() . "\n");
 * }
 * ```
 */
final class Refused extends RuntimeException
{
}
