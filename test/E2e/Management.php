<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\E2e;

use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use RuntimeException;
use Throwable;

use function array_reverse;
use function base64_encode;
use function escapeshellarg;
use function exec;
use function implode;
use function is_array;
use function is_string;
use function json_decode;
use function sprintf;

use const JSON_THROW_ON_ERROR;

/**
 * Clavia's Management API, as the machine client `seed-dev` made, through plain HTTP: what the tests register
 * (APIs, clients, people, roles), each removed again at the end. Grants are written from Clavia's shell only
 * (`clients:grant`, clavia's `docs/guides/scopes-and-roles.md`).
 */
final class Management
{
    /** The name of every person {@see Management::person()} registers. */
    public const string PERSON_NAME = 'clavia-php end to end';

    private ?string $token = null;

    /** @var list<callable(): mixed> */
    private array $cleanup = [];

    public function __construct(private readonly Stack $stack, private readonly Browser $browser)
    {
    }

    /**
     * An API, with the permissions `read:reports` and `write:reports`; its id.
     *
     * @param 'jwt'|'opaque' $format
     */
    public function resourceServer(string $identifier, string $format, string $name): string
    {
        $created = $this->call(RequestMethodInterface::METHOD_POST, '/resource-servers', [
            'identifier' => $identifier,
            'name' => $name,
            'access_token_format' => $format,
            'enforce_policies' => true,
            'allow_skipping_consent' => true,
            'mfa_policy' => 'optional',
            'permissions' => [['value' => 'read:reports'], ['value' => 'write:reports']],
        ]);
        $id = self::string($created, 'id');
        $this->cleanup[] = fn (): array => $this->call(
            RequestMethodInterface::METHOD_DELETE,
            '/resource-servers/' . $id,
        );

        return $id;
    }

    /** @param 'optional'|'required' $policy */
    public function requireMfa(string $resourceServerId, string $policy): void
    {
        $this->call(RequestMethodInterface::METHOD_PATCH, '/resource-servers/' . $resourceServerId, [
            'mfa_policy' => $policy,
        ]);
    }

    /**
     * A confidential machine client, by client credentials; its id and secret.
     *
     * @return array{string, string}
     */
    public function machineClient(string $name, bool $dpop): array
    {
        $created = $this->call(RequestMethodInterface::METHOD_POST, '/clients', [
            'name' => $name,
            'client_type' => 'confidential',
            'token_endpoint_auth_method' => 'client_secret_basic',
            'grant_types' => ['client_credentials'],
            'response_types' => [],
            'is_first_party' => true,
        ] + ($dpop ? ['dpop_bound_access_tokens' => true] : []));
        $id = self::string($created, 'client_id');
        $this->cleanup[] = fn (): array => $this->call(RequestMethodInterface::METHOD_DELETE, '/clients/' . $id);

        return [$id, self::string($created, 'client_secret')];
    }

    /** A first-party public application that signs people in with a password, by code and PKCE; its id. */
    public function application(string $name, string $redirectUri): string
    {
        $created = $this->call(RequestMethodInterface::METHOD_POST, '/clients', [
            'name' => $name,
            'client_type' => 'public',
            'token_endpoint_auth_method' => 'none',
            'redirect_uris' => [$redirectUri],
            'grant_types' => ['authorization_code'],
            'response_types' => ['code'],
            'is_first_party' => true,
            'connections' => ['password'],
        ]);
        $id = self::string($created, 'client_id');
        $this->cleanup[] = fn (): array => $this->call(RequestMethodInterface::METHOD_DELETE, '/clients/' . $id);

        return $id;
    }

    /**
     * A first-party confidential web application at \$appUrl, as examples/app runs: code and refresh token grants,
     * `client_secret_basic`, its callback and its signed-out page registered, a password connection; with
     * \$backChannelLogoutUri, told of every session that ends at Clavia, by `sid`; with \$dpop, registered with
     * `dpop_bound_access_tokens`, so every token request without a proof is refused. Its id and secret.
     *
     * @return array{string, string}
     */
    public function webApplication(
        string $name,
        string $appUrl,
        ?string $backChannelLogoutUri = null,
        bool $dpop = false,
    ): array {
        $created = $this->call(RequestMethodInterface::METHOD_POST, '/clients', [
            'name' => $name,
            'client_type' => 'confidential',
            'token_endpoint_auth_method' => 'client_secret_basic',
            'redirect_uris' => [$appUrl . '/auth/callback'],
            'post_logout_redirect_uris' => [$appUrl . '/'],
            'grant_types' => ['authorization_code', 'refresh_token'],
            'response_types' => ['code'],
            'is_first_party' => true,
            'connections' => ['password'],
        ] + ($backChannelLogoutUri === null ? [] : [
            'backchannel_logout_uri' => $backChannelLogoutUri,
            'backchannel_logout_session_required' => true,
        ]) + ($dpop ? ['dpop_bound_access_tokens' => true] : []));
        $id = self::string($created, 'client_id');
        $this->cleanup[] = fn (): array => $this->call(RequestMethodInterface::METHOD_DELETE, '/clients/' . $id);

        return [$id, self::string($created, 'client_secret')];
    }

    /** End every session of the person at Clavia, as an operator does: their applications are told (back-channel). */
    public function endSessions(string $userId): void
    {
        $this->call(RequestMethodInterface::METHOD_DELETE, '/users/' . $userId . '/sessions');
    }

    /** A person who signs in with a password; their id. */
    public function person(string $email, string $password): string
    {
        $created = $this->call(RequestMethodInterface::METHOD_POST, '/users', [
            'email' => $email,
            'password' => $password,
            'email_verified' => true,
            'name' => self::PERSON_NAME,
        ]);
        $id = self::string($created, 'id');
        $this->cleanup[] = fn (): array => $this->call(RequestMethodInterface::METHOD_DELETE, '/users/' . $id);

        return $id;
    }

    /** A role holding \$permission on the API, given to the person. */
    public function giveRole(string $name, string $resourceServerId, string $permission, string $userId): void
    {
        $created = $this->call(RequestMethodInterface::METHOD_POST, '/roles', [
            'name' => $name,
            'permissions' => [['resource_server_id' => $resourceServerId, 'value' => $permission]],
        ]);
        $id = self::string($created, 'id');
        $this->cleanup[] = fn (): array => $this->call(RequestMethodInterface::METHOD_DELETE, '/roles/' . $id);
        $this->call(RequestMethodInterface::METHOD_POST, '/roles/' . $id . '/users', ['user_ids' => [$userId]]);
    }

    /** Grant the machine client \$scope on the API, from Clavia's shell: the only way a grant is written. */
    public function grant(string $clientId, string $audience, string $scope): void
    {
        $command = implode(' ', [
            'docker compose -f',
            escapeshellarg($this->stack->composeFile()),
            'exec -T php php bin/clavia clients:grant',
            escapeshellarg($clientId),
            '--audience',
            escapeshellarg($audience),
            '--scope',
            escapeshellarg($scope),
            '2>&1',
        ]);
        exec($command, $output, $status);
        if ($status !== 0) {
            throw new RuntimeException(sprintf('clients:grant failed (%d): %s', $status, implode("\n", $output)));
        }
    }

    /** Remove what was registered, the latest first; what is already gone is left. */
    public function cleanUp(): void
    {
        foreach (array_reverse($this->cleanup) as $step) {
            try {
                $step();
            } catch (Throwable) {
                // Already gone, or the stack is going away: nothing to keep a run from finishing.
            }
        }
        $this->cleanup = [];
    }

    /**
     * @param array<string, mixed>|null $body
     * @return array<array-key, mixed>
     */
    private function call(string $method, string $path, ?array $body = null): array
    {
        $response = $this->browser->request($method, $this->stack->managementUrl('/api/v1' . $path), [
            'headers' => ['Authorization' => 'Bearer ' . $this->token()],
        ] + ($body === null ? [] : ['json' => $body]));
        $status = $response->getStatusCode();
        if ($status >= StatusCodeInterface::STATUS_BAD_REQUEST) {
            throw new RuntimeException(sprintf('%s %s: %d %s', $method, $path, $status, (string) $response->getBody()));
        }
        if ($status === StatusCodeInterface::STATUS_NO_CONTENT) {
            return [];
        }
        /** @var mixed $decoded */
        $decoded = json_decode((string) $response->getBody(), true, 64, JSON_THROW_ON_ERROR);

        return is_array($decoded) ? $decoded : [];
    }

    private function token(): string
    {
        if ($this->token !== null) {
            return $this->token;
        }
        [$id, $secret] = $this->stack->machineClient();
        $endpoint = $this->stack->authUrl('/oauth2/token');
        $response = $this->browser->request(RequestMethodInterface::METHOD_POST, $endpoint, [
            'headers' => ['Authorization' => 'Basic ' . base64_encode($id . ':' . $secret)],
            'form_params' => ['grant_type' => 'client_credentials', 'audience' => $this->stack->managementAudience()],
        ]);
        /** @var mixed $body */
        $body = json_decode((string) $response->getBody(), true, 8, JSON_THROW_ON_ERROR);

        return $this->token = is_array($body) ? self::string($body, 'access_token') : '';
    }

    /** @param array<array-key, mixed> $values */
    private static function string(array $values, string $name): string
    {
        $value = $values[$name] ?? null;
        if (!is_string($value) || $value === '') {
            throw new RuntimeException(sprintf('The Management API answered no %s.', $name));
        }

        return $value;
    }
}
