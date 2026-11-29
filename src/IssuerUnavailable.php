<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk;

use Override;
use RuntimeException;
use Throwable;

use function sprintf;

/**
 * The issuer could not be reached, or answered with something the SDK cannot use: its discovery document or its
 * keys. It names the endpoint (the discovery document, or the metadata member that names the endpoint, such as
 * `jwks_uri`), the problem, and the status when there was one; never the body, which is the issuer's to say. An
 * error answer of an OAuth endpoint gives its `error` code too (`errorCode`), never its description.
 *
 * Example:
 *
 * ```php
 * try {
 *     $key = $discovery->keys()->key($kid);
 * } catch (IssuerUnavailable $error) {
 *     // $error->endpoint === 'jwks_uri', $error->problem === IssuerProblem::UnexpectedStatus, $error->status === 503
 *     return $responses->createResponse(StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE);
 * }
 * ```
 */
final class IssuerUnavailable extends RuntimeException implements ClaviaError
{
    /** The discovery document's own name, for the call that fetches it. */
    public const string DISCOVERY = 'openid-configuration';

    /**
     * @param string|null $errorCode the OAuth 2.0 `error` code of an error answer from one of the issuer's OAuth
     *        endpoints (RFC 6749 §5.2), such as `invalid_grant`; never its `error_description`
     */
    public function __construct(
        public readonly string $endpoint,
        public readonly IssuerProblem $problem,
        public readonly ?int $status = null,
        ?Throwable $previous = null,
        public readonly ?string $errorCode = null,
    ) {
        parent::__construct(
            $status === null
                ? sprintf('The issuer\'s %s could not be used: %s.', $endpoint, $problem->value)
                : sprintf('The issuer\'s %s could not be used: %s (%d).', $endpoint, $problem->value, $status),
            0,
            $previous,
        );
    }

    #[Override]
    public function kind(): ErrorKind
    {
        return ErrorKind::IssuerUnavailable;
    }
}
