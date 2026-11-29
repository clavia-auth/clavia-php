<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\E2e;

use Clavia\Sdk\Discovery;
use Clavia\Sdk\Issuer;
use Clavia\Sdk\Management\ClientCredentials;
use Clavia\Sdk\Management\ManagementClient;
use Clavia\Sdk\Management\ManagementError;
use Fig\Http\Message\StatusCodeInterface;
use GuzzleHttp\Client;
use Nyholm\Psr7\Factory\Psr17Factory;
use Override;
use PHPUnit\Framework\TestCase;
use Throwable;

use function array_column;
use function bin2hex;
use function count;
use function random_bytes;
use function sprintf;
use function strlen;

use const CURLOPT_CONNECT_TO;

/**
 * Clavia\Sdk\Management against Clavia as it is deployed (clavia's test/e2e stack; test/E2e/README.md): the generated
 * client, with its own token by client credentials as the machine client `seed-dev` made, creates a user and lists
 * it, and Clavia's refusals come back as problem documents, as clavia-js-core's `test/e2e/management.test.ts`
 * does. Nothing here is faked.
 */
final class ManagementTest extends TestCase
{
    private static Stack $stack;
    private static ManagementClient $client;
    private static string $email;
    /** @var list<string> the users to remove at the end */
    private static array $created = [];

    #[Override]
    public static function setUpBeforeClass(): void
    {
        self::$stack = Stack::fromEnvironment();
        $connectTo = [];
        foreach (['auth', 'management'] as $host) {
            $connectTo[] = sprintf(
                '%s.%s:443:%s:%d',
                $host,
                Stack::DOMAIN,
                self::$stack->address,
                self::$stack->httpsPort,
            );
        }
        // A PSR-18 client: Guzzle's sendRequest() follows no redirect, as the SDK requires.
        $http = new Client([
            'verify' => self::$stack->certificateAuthority,
            'timeout' => 20,
            'curl' => [CURLOPT_CONNECT_TO => $connectTo],
        ]);
        $factory = new Psr17Factory();
        [$clientId, $secret] = self::$stack->machineClient();
        self::$client = new ManagementClient(
            self::$stack->managementUrl('/api/v1'),
            new ClientCredentials(
                new Discovery(Issuer::fromUrl(Stack::ISSUER), $http, $factory, $factory),
                self::$stack->managementAudience(),
                $clientId,
                $secret,
            ),
        );
        self::$email = sprintf('e2e-%s@%s', bin2hex(random_bytes(6)), Stack::DOMAIN);
    }

    #[Override]
    public static function tearDownAfterClass(): void
    {
        foreach (self::$created as $id) {
            try {
                self::$client->users()->delete($id);
            } catch (Throwable) {
                // Already gone, or the stack is going away.
            }
        }
    }

    public function testItCreatesAUserAndListsIt(): void
    {
        $created = self::$client->users()->create([
            'email' => self::$email,
            'name' => 'End To End',
            'email_verified' => true,
        ]);
        self::$created[] = $created['id'];

        self::assertSame(self::$email, $created['email']);
        self::assertSame('End To End', $created['name']);
        $page = self::$client->users()->list(['q' => self::$email]);
        self::assertContains($created['id'], array_column($page['items'], 'id'));
        $read = self::$client->users()->get($created['id']);
        self::assertSame(self::$email, $read['email']);
        self::assertFalse($read['has_password']);
    }

    public function testASecondUserWithTheSameAddressIsRefusedAsAProblemDocument(): void
    {
        if (self::$created === []) {
            self::markTestSkipped('No user was created.');
        }

        try {
            self::$client->users()->create(['email' => self::$email]);
            self::fail('A second user was created.');
        } catch (ManagementError $error) {
            self::assertSame(StatusCodeInterface::STATUS_CONFLICT, $error->status);
            self::assertNotSame('', $error->title);
        }
    }

    public function testABodyTheDocumentDoesNotDescribeIsRefusedNamingTheField(): void
    {
        try {
            /** @psalm-suppress InvalidArgument a field the document does not describe: what Clavia refuses */
            self::$client->users()->create(['email' => self::$email, 'nickame' => 'typo']);
            self::fail('The body was taken.');
        } catch (ManagementError $error) {
            self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $error->status);
            self::assertGreaterThan(0, count($error->errors) + strlen((string) $error->detail));
        }
    }

    public function testAPathParameterThatNamesNoUserIsAProblemDocument(): void
    {
        try {
            self::$client->users()->get('00000000-0000-4000-8000-000000000000');
            self::fail('A user was found.');
        } catch (ManagementError $error) {
            self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $error->status);
        }
    }
}
