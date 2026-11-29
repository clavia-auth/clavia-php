<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit\Application;

use Clavia\Sdk\Application\InMemorySessionStore;
use Clavia\Sdk\Application\SessionStore;
use Clavia\Sdk\Test\Unit\Fake\FakeClock;
use Clavia\Sdk\Testing\SessionStoreContract;
use Override;

final class InMemorySessionStoreTest extends SessionStoreContract
{
    private FakeClock $clock;

    #[Override]
    protected function setUp(): void
    {
        $this->clock = new FakeClock();
    }

    #[Override]
    protected function sessionStore(): SessionStore
    {
        return InMemorySessionStore::forDevelopment($this->clock);
    }

    #[Override]
    protected function wait(int $seconds): void
    {
        $this->clock->advance($seconds);
    }
}
