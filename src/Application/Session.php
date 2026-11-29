<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Application;

use InvalidArgumentException;
use JsonException;

use function json_encode;
use function sprintf;
use function strlen;

use const JSON_THROW_ON_ERROR;
use const JSON_UNESCAPED_SLASHES;
use const JSON_UNESCAPED_UNICODE;

/**
 * A signed-in session: the person, their tokens, its times, and the application's own data (clavia's
 * `docs/design/sdks.md` §4, _Values_). It lives on the server, sealed in a {@see SessionStore}; the browser holds a
 * {@see Handle} to it and nothing else. Times are seconds since the epoch.
 *
 * Example:
 *
 * ```php
 * $session = Session::start($person, $sid, $tokens, now: $now, lifetime: 7 * 86_400);
 * $session = $session->withData(['theme' => 'dark']);   // at most 4 KiB of JSON
 * ```
 */
final readonly class Session
{
    /** The most the application's data may weigh, as JSON. */
    public const int MAX_DATA_BYTES = 4096;

    /**
     * @param string|null $sid the person's session at the issuer, which back-channel logout names
     * @param int $expiresAt the absolute end: after it the person signs in again, however active
     * @param int $lastSeenAt when the session was last used, for its idle lifetime
     * @param mixed $data the application's own, as JSON
     */
    private function __construct(
        public Person $person,
        public ?string $sid,
        public TokenSet $tokens,
        public int $createdAt,
        public int $expiresAt,
        public int $lastSeenAt,
        public mixed $data,
    ) {
    }

    /**
     * A session begun \$now, for \$lifetime seconds at most.
     *
     * @throws InvalidArgumentException when the lifetime is not positive, or the data is not JSON of 4 KiB at most
     */
    public static function start(
        Person $person,
        ?string $sid,
        TokenSet $tokens,
        int $now,
        int $lifetime,
        mixed $data = null,
    ): self {
        if ($lifetime <= 0) {
            throw new InvalidArgumentException('A session lasts some time.');
        }

        return self::restore($person, $sid === '' ? null : $sid, $tokens, $now, $now + $lifetime, $now, $data);
    }

    /**
     * A session as it was sealed: what a store gives back.
     *
     * @throws InvalidArgumentException when the times are out of order, or the data is not JSON of 4 KiB at most
     */
    public static function restore(
        Person $person,
        ?string $sid,
        TokenSet $tokens,
        int $createdAt,
        int $expiresAt,
        int $lastSeenAt,
        mixed $data,
    ): self {
        if ($expiresAt <= $createdAt || $lastSeenAt < $createdAt) {
            throw new InvalidArgumentException('A session ends after it starts, and is seen after it starts.');
        }
        self::checkData($data);

        return new self($person, $sid, $tokens, $createdAt, $expiresAt, $lastSeenAt, $data);
    }

    /** The same session with new tokens, as a refresh gives them. */
    public function withTokens(TokenSet $tokens): self
    {
        return new self(
            $this->person,
            $this->sid,
            $tokens,
            $this->createdAt,
            $this->expiresAt,
            $this->lastSeenAt,
            $this->data,
        );
    }

    /** The same session, seen at \$now. */
    public function seenAt(int $now): self
    {
        return new self(
            $this->person,
            $this->sid,
            $this->tokens,
            $this->createdAt,
            $this->expiresAt,
            $now > $this->lastSeenAt ? $now : $this->lastSeenAt,
            $this->data,
        );
    }

    /** @throws InvalidArgumentException when \$data is not JSON of 4 KiB at most */
    public function withData(mixed $data): self
    {
        self::checkData($data);

        return new self(
            $this->person,
            $this->sid,
            $this->tokens,
            $this->createdAt,
            $this->expiresAt,
            $this->lastSeenAt,
            $data,
        );
    }

    private static function checkData(mixed $data): void
    {
        try {
            $json = json_encode($data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        } catch (JsonException) {
            throw new InvalidArgumentException('A session\'s data is JSON.');
        }
        if (strlen($json) > self::MAX_DATA_BYTES) {
            throw new InvalidArgumentException(sprintf(
                'A session\'s data is %d bytes of JSON; at most %d.',
                strlen($json),
                self::MAX_DATA_BYTES,
            ));
        }
    }
}
