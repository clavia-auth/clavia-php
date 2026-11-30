<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Example;

use InvalidArgumentException;
use Psr\SimpleCache\InvalidArgumentException as InvalidKey;

/** A key {@see RedisCache} refuses (PSR-16 §1.2). */
final class InvalidCacheKey extends InvalidArgumentException implements InvalidKey
{
    public function __construct()
    {
        parent::__construct('A cache key is not empty, and holds none of {}()/\@:.');
    }
}
