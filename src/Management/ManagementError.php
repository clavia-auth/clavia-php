<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Management;

use Clavia\Sdk\ClaviaError;
use Clavia\Sdk\ErrorKind;
use DateTimeImmutable;
use Fig\Http\Message\StatusCodeInterface;
use JsonException;
use Override;
use Psr\Http\Message\ResponseInterface;
use RuntimeException;
use Throwable;

use function array_is_list;
use function ceil;
use function is_array;
use function is_string;
use function json_decode;
use function max;
use function preg_match;
use function sprintf;
use function strlen;
use function trim;

use const JSON_THROW_ON_ERROR;

/**
 * The Management API refused a call, or could not be reached (clavia's `docs/design/sdks.md` §2, _Errors_).
 *
 * A refusal carries the RFC 9457 problem document the API answered with: `status`, `type`, `title`, `detail`, and
 * `errors`, the fields or parameters at fault. A refused token (RFC 6750 §3) carries its `error` code as `title` and
 * `errorCode`, and its `WWW-Authenticate` challenge, so a `401` asking for a stronger sign-in
 * (`insufficient_user_authentication`, RFC 9470 §3) can be told apart. A `429` or a `503` carries its `Retry-After`,
 * in seconds. When no answer came, or none that could be read, `status` is null.
 *
 * The client retries nothing on its own but a `401` once, with a new token: a `429` is the caller's to wait out.
 * The message names the status and the bearer error code, never what the API wrote: that is in `title`, `detail`
 * and `errors`, for the application to show or not.
 *
 * Example:
 *
 * ```php
 * try {
 *     $clavia->users()->create(['email' => $email]);
 * } catch (ManagementError $error) {
 *     if ($error->status === StatusCodeInterface::STATUS_CONFLICT) {
 *         // the address is taken
 *     } elseif ($error->retryAfter !== null) {
 *         // wait $error->retryAfter seconds
 *     } else {
 *         throw $error;
 *     }
 * }
 * ```
 */
final class ManagementError extends RuntimeException implements ClaviaError
{
    /** The problem type an answer that names none has (RFC 9457 §4.2.1). */
    public const string ABOUT_BLANK = 'about:blank';

    /** An OAuth 2.0 `error` code: RFC 6749 §5.2's characters, at most 64 of them. */
    private const string ERROR_CODE = '/^[\x20\x21\x23-\x5B\x5D-\x7E]{1,64}$/D';

    /**
     * @param int|null $status the HTTP status, or null when no answer came
     * @param string $title the problem's title, or the bearer error code (`invalid_token`) of a refused token
     * @param list<ProblemDetail> $errors which fields or parameters were refused, and why
     * @param int|null $retryAfter for a `429` or a `503`, the seconds to wait before trying again, when the API said
     * @param string|null $challenge the `WWW-Authenticate` challenge of a refused token, if any
     * @param string|null $errorCode the bearer error code of a refused token (RFC 6750 §3.1), if any
     */
    public function __construct(
        public readonly ?int $status,
        public readonly string $title,
        public readonly string $type = self::ABOUT_BLANK,
        public readonly ?string $detail = null,
        public readonly array $errors = [],
        public readonly ?int $retryAfter = null,
        public readonly ?string $challenge = null,
        public readonly ?string $errorCode = null,
        ?Throwable $previous = null,
    ) {
        parent::__construct(
            match (true) {
                $status === null => 'The Management API could not be reached, or its answer could not be read.',
                $errorCode !== null => sprintf('The Management API answered %d (%s).', $status, $errorCode),
                default => sprintf('The Management API answered %d.', $status),
            },
            0,
            $previous,
        );
    }

    /**
     * The refusal \$response carries: its problem document, or its bearer error, or only its status. \$now, a Unix
     * timestamp, is what an HTTP-date `Retry-After` is counted from.
     *
     * @internal
     * @psalm-internal Clavia\Sdk
     */
    public static function fromResponse(ResponseInterface $response, int $now): self
    {
        $status = $response->getStatusCode();
        try {
            /** @var mixed $json */
            $json = json_decode((string) $response->getBody(), true, 16, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            $json = null;
        }
        $document = is_array($json) && !array_is_list($json) ? $json : [];
        /** @var mixed $error */
        $error = $document['error'] ?? null;
        $code = is_string($error) && preg_match(self::ERROR_CODE, $error) === 1 ? $error : null;
        /** @var mixed $title */
        $title = $document['title'] ?? null;
        /** @var mixed $type */
        $type = $document['type'] ?? null;
        /** @var mixed $detail */
        $detail = $document['detail'] ?? $document['error_description'] ?? null;
        $phrase = $response->getReasonPhrase();

        return new self(
            $status,
            is_string($title) ? $title : ($code ?? ($phrase !== '' ? $phrase : sprintf('HTTP %d', $status))),
            is_string($type) && $type !== '' ? $type : self::ABOUT_BLANK,
            is_string($detail) ? $detail : null,
            self::problemDetails($document['errors'] ?? null),
            $status === StatusCodeInterface::STATUS_TOO_MANY_REQUESTS
                || $status === StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE
                ? self::retryAfter($response->getHeaderLine('Retry-After'), $now)
                : null,
            $response->hasHeader('WWW-Authenticate') ? $response->getHeaderLine('WWW-Authenticate') : null,
            $code,
        );
    }

    /**
     * No answer, or none that could be read.
     *
     * @internal
     * @psalm-internal Clavia\Sdk
     */
    public static function unreachable(string $title, ?Throwable $previous = null): self
    {
        return new self(null, $title, previous: $previous);
    }

    #[Override]
    public function kind(): ErrorKind
    {
        return ErrorKind::ManagementError;
    }

    /**
     * `Retry-After` in seconds: delay-seconds, or an HTTP-date counted from \$now (RFC 9110 §10.2.3).
     */
    private static function retryAfter(string $value, int $now): ?int
    {
        $value = trim($value);
        if ($value === '') {
            return null;
        }
        if (preg_match('/^\d+$/D', $value) === 1) {
            return strlen($value) > 9 ? 999_999_999 : (int) $value;
        }
        $date = DateTimeImmutable::createFromFormat('D, d M Y H:i:s \G\M\T', $value);

        return $date === false ? null : max(0, (int) ceil($date->getTimestamp() - $now));
    }

    /** @return list<ProblemDetail> */
    private static function problemDetails(mixed $errors): array
    {
        if (!is_array($errors) || !array_is_list($errors)) {
            return [];
        }
        $details = [];
        /** @var mixed $error */
        foreach ($errors as $error) {
            if (!is_array($error)) {
                continue;
            }
            /** @var mixed $detail */
            $detail = $error['detail'] ?? null;
            /** @var mixed $pointer */
            $pointer = $error['pointer'] ?? null;
            /** @var mixed $parameter */
            $parameter = $error['parameter'] ?? null;
            $details[] = ProblemDetail::of(
                is_string($detail) && $detail !== '' ? $detail : 'Invalid.',
                is_string($pointer) ? $pointer : null,
                is_string($parameter) ? $parameter : null,
            );
        }

        return $details;
    }
}
