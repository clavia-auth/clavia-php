<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Application;

use Clavia\Sdk\Internal\Base64Url;
use InvalidArgumentException;
use RuntimeException;
use SensitiveParameter;

use function array_values;
use function getenv;
use function is_string;
use function openssl_decrypt;
use function openssl_encrypt;
use function preg_split;
use function random_bytes;
use function sprintf;
use function str_starts_with;
use function strlen;
use function substr;

use const OPENSSL_RAW_DATA;
use const PREG_SPLIT_NO_EMPTY;

/**
 * The keys session records and sign-in attempts are sealed with: AES-256-GCM, with what the record is kept under
 * bound in as associated data, so a record moved under another key does not open (clavia's `docs/design/sdks.md`
 * §2 _Where the session lives_, §7). Each key is 32 bytes, base64url. The first seals, every one opens: a key is
 * rotated by putting the new one first, and dropping the old one once its sessions have ended.
 *
 * A sealed record is `v1.` then base64url(IV ‖ ciphertext ‖ tag), as `@clavia-auth/core` seals its own. Nothing
 * shows a key: not `var_dump()`, not an exception, which names a key by its position only.
 *
 * Example:
 *
 * ```php
 * $keys = SessionKeys::fromEnvironment();                   // CLAVIA_SESSION_KEY: one key, or several
 * $keys = SessionKeys::fromKeys([$newKey, $previousKey]);   // rotating
 * ```
 */
final readonly class SessionKeys
{
    /** The environment variable {@see SessionKeys::fromEnvironment()} reads. */
    public const string VARIABLE = 'CLAVIA_SESSION_KEY';

    private const string VERSION = 'v1.';
    private const string CIPHER = 'aes-256-gcm';
    private const int IV_BYTES = 12;
    private const int TAG_BYTES = 16;

    /** @param non-empty-list<string> $keys raw, 32 bytes each */
    private function __construct(private array $keys)
    {
    }

    /**
     * @param array<array-key, string> $keys base64url, 32 bytes each; the first seals
     * @throws InvalidArgumentException when there is none, or one is not 32 bytes of base64url
     */
    public static function fromKeys(#[SensitiveParameter] array $keys): self
    {
        $raw = [];
        foreach (array_values($keys) as $position => $key) {
            $bytes = Base64Url::decode($key);
            if ($bytes === null || strlen($bytes) !== 32) {
                // Which one, never what it is.
                throw new InvalidArgumentException(sprintf(
                    'Session key %d is not 32 bytes of base64url.',
                    $position + 1,
                ));
            }
            $raw[] = $bytes;
        }
        if ($raw === []) {
            throw new InvalidArgumentException('A session key is required: 32 bytes, base64url.');
        }

        return new self($raw);
    }

    /**
     * The keys `CLAVIA_SESSION_KEY` holds, separated by commas or spaces, from \$variables when given (for tests),
     * from the process's environment otherwise.
     *
     * @param array<string, string>|null $variables
     * @throws InvalidArgumentException when the variable is missing, or holds a key that is not one
     */
    public static function fromEnvironment(#[SensitiveParameter] ?array $variables = null): self
    {
        $value = $variables === null ? getenv(self::VARIABLE) : ($variables[self::VARIABLE] ?? null);
        if (!is_string($value) || $value === '') {
            throw new InvalidArgumentException(sprintf('%s is not set.', self::VARIABLE));
        }

        $keys = preg_split('/[\s,]+/', $value, -1, PREG_SPLIT_NO_EMPTY);

        return self::fromKeys($keys === false ? [] : $keys);
    }

    /** A new key, as `CLAVIA_SESSION_KEY` takes it: for a script that makes one. */
    public static function generate(): string
    {
        return Base64Url::encode(random_bytes(32));
    }

    /** \$plaintext sealed for \$context, with the first key. */
    public function seal(#[SensitiveParameter] string $plaintext, string $context): string
    {
        $iv = random_bytes(self::IV_BYTES);
        $tag = '';
        $ciphertext = openssl_encrypt(
            $plaintext,
            self::CIPHER,
            $this->keys[0],
            OPENSSL_RAW_DATA,
            $iv,
            $tag,
            $context,
            self::TAG_BYTES,
        );
        if ($ciphertext === false) {
            throw new RuntimeException('A record could not be sealed.');
        }

        return self::VERSION . Base64Url::encode($iv . $ciphertext . $tag);
    }

    /**
     * What \$sealed holds, or null when it does not open: sealed for another context, with a key not held, tampered,
     * truncated, or not a sealed record at all.
     */
    public function open(string $sealed, string $context): ?string
    {
        if (!str_starts_with($sealed, self::VERSION)) {
            return null;
        }
        $bytes = Base64Url::decode(substr($sealed, strlen(self::VERSION)));
        if ($bytes === null || strlen($bytes) < self::IV_BYTES + self::TAG_BYTES) {
            return null;
        }
        $iv = substr($bytes, 0, self::IV_BYTES);
        $tag = substr($bytes, -self::TAG_BYTES);
        $ciphertext = substr($bytes, self::IV_BYTES, -self::TAG_BYTES);
        foreach ($this->keys as $key) {
            $plaintext = openssl_decrypt($ciphertext, self::CIPHER, $key, OPENSSL_RAW_DATA, $iv, $tag, $context);
            if ($plaintext !== false) {
                return $plaintext;
            }
        }

        return null;
    }

    /** @return array<string, string> */
    public function __debugInfo(): array
    {
        return ['keys' => '[hidden]'];
    }
}
