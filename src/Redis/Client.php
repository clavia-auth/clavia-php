<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Redis;

use InvalidArgumentException;
use Redis;
use RedisException;
use RuntimeException;

use function is_string;
use function sprintf;

/**
 * What the Redis adapters need of an `ext-redis` client, checked when one is given.
 *
 * @internal
 * @psalm-internal Clavia\Sdk
 */
final class Client
{
    /**
     * The client must leave values and keys as they are: the stores' scripts read and name them directly.
     *
     * @throws InvalidArgumentException when it serializes values or prefixes keys
     */
    public static function check(Redis $redis): void
    {
        if ($redis->getOption(Redis::OPT_SERIALIZER) !== Redis::SERIALIZER_NONE) {
            throw new InvalidArgumentException('The Redis client must use no serializer (Redis::OPT_SERIALIZER).');
        }
        /** @var mixed $prefix a string, or null or false when none is set */
        $prefix = $redis->getOption(Redis::OPT_PREFIX);
        if (is_string($prefix) && $prefix !== '') {
            throw new InvalidArgumentException(
                'The Redis client must add no prefix of its own (Redis::OPT_PREFIX): pass the store a prefix instead.',
            );
        }
    }

    public static function unreachable(string $what, RedisException $cause): RuntimeException
    {
        return new RuntimeException(sprintf('The %s could not be reached.', $what), 0, $cause);
    }
}
