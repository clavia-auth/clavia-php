<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\Unit\Generator;

use Clavia\Sdk\Generator\ManagementGenerator;
use Clavia\Sdk\Generator\Refused;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function array_keys;
use function array_replace_recursive;
use function str_repeat;
use function token_get_all;

use const TOKEN_PARSE;

/**
 * The generator on a small document: what it writes for each kind of operation and schema, and what it refuses.
 */
final class ManagementGeneratorTest extends TestCase
{
    private const string HEADER = "/**\n * The header.\n */\n";

    public function testItWritesOneClassPerTagAndTheClient(): void
    {
        $files = self::generate();

        self::assertSame([
            'src/Management/ManagementClient.php',
            'src/Management/Operations/Roles.php',
            'src/Management/Operations/Users.php',
            'src/Management/Schemas.php',
        ], array_keys($files));
        $client = $files['src/Management/ManagementClient.php'];
        self::assertStringContainsString("public const string RELEASE = '0.6.1';", $client);
        self::assertStringContainsString("'read:users' => 'View end users',", $client);
        self::assertStringContainsString(
            "    public function users(): Users\n    {\n        return new Users(\$this->http);\n    }",
            $client,
        );
        self::assertStringContainsString('public function roles(): Roles', $client);
        foreach ($files as $path => $contents) {
            self::assertStringStartsWith("<?php\n\n" . self::HEADER . "\ndeclare(strict_types=1);\n", $contents, $path);
            // Valid PHP: a parse error throws.
            token_get_all($contents, TOKEN_PARSE);
        }
    }

    public function testTheSameDocumentGivesTheSameBytes(): void
    {
        self::assertSame(self::generate(), self::generate());
    }

    public function testAMethodIsItsOperationIdWithoutItsTagsNoun(): void
    {
        $files = self::generate();
        $users = $files['src/Management/Operations/Users.php'];
        $roles = $files['src/Management/Operations/Roles.php'];

        self::assertStringContainsString('public function list(array $query = []): array', $users);
        self::assertStringContainsString('public function create(array $body): array', $users);
        self::assertStringContainsString('public function get(string $userId): array', $users);
        self::assertStringContainsString('public function listSessions(string $userId, array $query): array', $users);
        self::assertStringContainsString('public function endSession(string $userId, string $sid): void', $users);
        self::assertStringContainsString('public function listUsers(string $roleId): array', $roles);
        self::assertStringContainsString('`DELETE /api/v1/users/{user_id}/sessions/{sid}` (`endUserSession`)', $users);
        self::assertStringContainsString('with `delete:users`.', $users);
        self::assertStringContainsString('@deprecated The document marks this operation deprecated.', $roles);
    }

    public function testPathParametersAreNamedAndTheQueryIsAShape(): void
    {
        $users = self::generate()['src/Management/Operations/Users.php'];

        self::assertStringContainsString(
            "            'endUserSession',\n"
            . "            RequestMethodInterface::METHOD_DELETE,\n"
            . "            '/api/v1/users/{user_id}/sessions/{sid}',\n"
            . "            ['user_id' => \$userId, 'sid' => \$sid],\n",
            $users,
        );
        self::assertStringContainsString('@param array{page?: int, q?: string} $query', $users);
        // A required query parameter makes the query required.
        self::assertStringContainsString("@param array{active: bool, 'sort-by'?: 'created'|'email'} \$query", $users);
        self::assertStringContainsString('query: $query,', $users);
        self::assertStringContainsString(
            '@throws InvalidArgumentException when a path parameter names no one resource; nothing is sent',
            $users,
        );
    }

    public function testBodiesAndAnswersAreTyped(): void
    {
        $files = self::generate();
        $users = $files['src/Management/Operations/Users.php'];

        self::assertStringContainsString("     * @param UserCreate \$body\n     * @return User\n", $users);
        self::assertStringContainsString(
            "        /** @var User \$answer */\n        \$answer = \$this->http->json(",
            $users,
        );
        self::assertStringContainsString('body: $body,', $users);
        self::assertStringContainsString('@psalm-import-type User from Schemas', $users);
        self::assertStringContainsString('@psalm-import-type UserCreate from Schemas', $users);
        // Bytes in one of several types: the type is the caller's to say.
        self::assertStringContainsString(
            'public function setAvatar(string $userId, StreamInterface|string $body, string $contentType): void',
            $users,
        );
        self::assertStringContainsString("@param 'image/png'|'image/jpeg' \$contentType", $users);
        self::assertStringContainsString("bytes: \$body,\n            contentType: \$contentType,", $users);
        // Bytes in one type: it is sent as that.
        self::assertStringContainsString("contentType: 'application/x-ndjson',", $users);
        // Bytes answered.
        self::assertStringContainsString('public function getAvatar(string $userId): Binary', $users);
        self::assertStringContainsString("accept: ['image/png'],", $users);
    }

    public function testSchemasAreArrayShapes(): void
    {
        $schemas = self::generate()['src/Management/Schemas.php'];

        self::assertStringContainsString(
            " * @psalm-type User = array{\n"
            . " *     id: string,\n"
            . " *     email: string,\n"
            . " *     name: string|null,\n"
            . " *     age?: int,\n"
            . " *     score?: float|int,\n"
            . " *     active: bool,\n"
            . " *     status: 'active'|'blocked',\n"
            . " *     tags: list<string>,\n"
            . " *     app_metadata: AppMetadata,\n"
            . " *     'x-legacy'?: string,\n"
            . " * }\n",
            $schemas,
        );
        self::assertStringContainsString(" * @psalm-type AppMetadata = array<string, mixed>\n", $schemas);
        self::assertStringContainsString(" * @psalm-type Labels = array<string, string>\n", $schemas);
        self::assertStringContainsString(" * @psalm-type Nothing = array<never, never>\n", $schemas);
        self::assertStringContainsString(" * @psalm-type Flat = string|int|bool|list<string>\n", $schemas);
        // An object that allows more than it names is an open shape.
        self::assertStringContainsString(
            " * @psalm-type Open = array{\n *     id: string,\n *     ...\n * }\n",
            $schemas,
        );
        // A union too long for a line is one member per line, in parentheses.
        self::assertStringContainsString(
            " * @psalm-type Long = (\n *     '" . str_repeat('a', 40) . "'\n *     |'" . str_repeat('b', 40) . "'\n",
            $schemas,
        );
        self::assertStringContainsString("final class Schemas\n{\n    private function __construct()\n", $schemas);
    }

    /** @return iterable<string, array{array<array-key, mixed>, string}> */
    public static function refusals(): iterable
    {
        $get = ['tags' => ['users'], 'responses' => ['204' => ['description' => 'Done.']]];

        yield 'a path outside /api/v1' => [
            ['paths' => ['/api/v2/users' => ['get' => $get + ['operationId' => 'a']]]],
            'outside /api/v1',
        ];
        yield 'no operationId' => [['paths' => ['/api/v1/x' => ['get' => $get]]], 'no operationId'];
        yield 'no tag' => [
            ['paths' => ['/api/v1/x' => ['get' => ['operationId' => 'listX', 'responses' => $get['responses']]]]],
            'has no tag',
        ];
        yield 'two operations named alike' => [
            ['paths' => [
                '/api/v1/a' => ['get' => $get + ['operationId' => 'listUsers']],
                '/api/v1/b' => ['get' => $get + ['operationId' => 'listUser']],
            ]],
            'would both be users()->list()',
        ];
        yield 'a header parameter' => [
            ['paths' => ['/api/v1/x' => ['get' => $get + ['operationId' => 'getX', 'parameters' => [
                ['name' => 'X-Id', 'in' => 'header', 'schema' => ['type' => 'string']],
            ]]]]],
            'a header parameter',
        ];
        yield 'a query parameter that is a list' => [
            ['paths' => ['/api/v1/x' => ['get' => $get + ['operationId' => 'getX', 'parameters' => [
                ['name' => 'ids', 'in' => 'query', 'schema' => ['type' => 'array', 'items' => ['type' => 'string']]],
            ]]]]],
            'is not a scalar',
        ];
        yield 'a path parameter not declared' => [
            ['paths' => ['/api/v1/x/{id}' => ['get' => $get + ['operationId' => 'getX']]]],
            '{id} is not a declared path parameter',
        ];
        yield 'a form body' => [
            ['paths' => ['/api/v1/x' => ['post' => $get + ['operationId' => 'postX', 'requestBody' => ['content' => [
                'application/x-www-form-urlencoded' => ['schema' => ['type' => 'object']],
            ]]]]]],
            'neither one JSON object nor bytes',
        ];
        yield 'two successful answers with a body' => [
            ['paths' => ['/api/v1/x' => ['get' => ['tags' => ['users'], 'operationId' => 'getX', 'responses' => [
                '200' => ['content' => ['application/json' => ['schema' => ['type' => 'object']]]],
                '201' => ['content' => ['application/json' => ['schema' => ['type' => 'object']]]],
            ]]]]],
            'two successful answers',
        ];
        yield 'no successful answer' => [
            ['paths' => ['/api/v1/x' => ['get' => ['tags' => ['users'], 'operationId' => 'getX', 'responses' => [
                '404' => ['description' => 'No.'],
            ]]]]],
            'no successful answer',
        ];
        yield 'allOf' => [
            ['components' => ['schemas' => ['Combined' => ['allOf' => [['type' => 'object']]]]]],
            'allOf',
        ];
        yield 'a reference outside the document' => [
            ['components' => ['schemas' => ['Far' => ['$ref' => 'other.yaml#/User']]]],
            'not a reference to one of the document\'s schemas',
        ];
        yield 'a schema referring to itself' => [
            ['components' => ['schemas' => ['Tree' => ['type' => 'object', 'properties' => [
                'children' => ['type' => 'array', 'items' => ['$ref' => '#/components/schemas/Tree']],
            ]]]]],
            'refers to itself',
        ];
        yield 'a schema PHP keeps the name of' => [
            ['components' => ['schemas' => ['List' => ['type' => 'string']]]],
            'which PHP or the generated code keeps',
        ];
        yield 'bytes inside JSON' => [
            ['components' => ['schemas' => ['File' => ['type' => 'string', 'format' => 'binary']]]],
            'bytes inside a JSON document',
        ];
        yield 'a docblock-ending enum' => [
            ['components' => ['schemas' => ['Odd' => ['type' => 'string', 'enum' => ['*/']]]]],
            'cannot be written in a docblock',
        ];
        yield 'no scope' => [
            ['components' => ['securitySchemes' => ['managementToken' => ['flows' => ['clientCredentials' => [
                'scopes' => null,
            ]]]]]],
            'defines no scope',
        ];
    }

    /** @param array<array-key, mixed> $change */
    #[DataProvider('refusals')]
    public function testItRefusesWhatItCannotWrite(array $change, string $message): void
    {
        try {
            self::generate($change);
            self::fail('The document was written.');
        } catch (Refused $refused) {
            self::assertStringContainsString($message, $refused->getMessage());
        }
    }

    public function testItRefusesAReleaseThatIsNone(): void
    {
        $this->expectException(Refused::class);

        new ManagementGenerator(self::document(), 'edge', self::HEADER);
    }

    /**
     * @param array<array-key, mixed> $change merged into the document; `paths` replaces its paths
     * @return array<string, string>
     */
    private static function generate(array $change = []): array
    {
        $document = array_replace_recursive(self::document(), $change);
        if (isset($change['paths'])) {
            // The paths given are the document's only ones.
            $document = ['paths' => $change['paths']] + $document;
        }

        return (new ManagementGenerator($document, '0.6.1', self::HEADER))->files();
    }

    /** @return array<array-key, mixed> */
    private static function document(): array
    {
        $ok = static fn (string $schema): array => ['200' => ['description' => 'OK.', 'content' => [
            'application/json' => ['schema' => ['$ref' => '#/components/schemas/' . $schema]],
        ]]];
        $none = ['204' => ['description' => 'Done.']];
        $userId = ['$ref' => '#/components/parameters/UserId'];

        return [
            'openapi' => '3.0.3',
            'tags' => [['name' => 'users', 'x-displayName' => 'Users'], ['name' => 'roles']],
            'paths' => [
                '/api/v1/users' => [
                    'get' => [
                        'tags' => ['users'],
                        'operationId' => 'listUsers',
                        'summary' => 'List users',
                        'security' => [['managementToken' => ['read:users']]],
                        'parameters' => [
                            ['name' => 'page', 'in' => 'query', 'schema' => ['type' => 'integer']],
                            ['name' => 'q', 'in' => 'query', 'schema' => ['type' => 'string']],
                        ],
                        'responses' => $ok('UserPage'),
                    ],
                    'post' => [
                        'tags' => ['users'],
                        'operationId' => 'createUser',
                        'summary' => 'Create a user',
                        'requestBody' => ['required' => true, 'content' => [
                            'application/json' => ['schema' => ['$ref' => '#/components/schemas/UserCreate']],
                        ]],
                        'responses' => [201 => $ok('User')['200'], '400' => ['description' => 'No.']],
                    ],
                ],
                '/api/v1/users/{user_id}' => [
                    'parameters' => [$userId],
                    'get' => ['tags' => ['users'], 'operationId' => 'getUser', 'responses' => $ok('User')],
                ],
                '/api/v1/users/{user_id}/sessions' => [
                    'parameters' => [$userId],
                    'get' => [
                        'tags' => ['users'],
                        'operationId' => 'listUserSessions',
                        'parameters' => [
                            [
                                'name' => 'active',
                                'in' => 'query',
                                'required' => true,
                                'schema' => ['type' => 'boolean'],
                            ],
                            ['name' => 'sort-by', 'in' => 'query', 'schema' => ['enum' => ['created', 'email']]],
                        ],
                        'responses' => $ok('Open'),
                    ],
                ],
                '/api/v1/users/{user_id}/sessions/{sid}' => [
                    'parameters' => [$userId, ['name' => 'sid', 'in' => 'path', 'required' => true, 'schema' => [
                        'type' => 'string',
                    ]]],
                    'delete' => [
                        'tags' => ['users'],
                        'operationId' => 'endUserSession',
                        'security' => [['managementToken' => ['delete:users']]],
                        'responses' => $none,
                    ],
                ],
                '/api/v1/users/{user_id}/avatar' => [
                    'parameters' => [$userId],
                    'get' => ['tags' => ['users'], 'operationId' => 'getUserAvatar', 'responses' => ['200' => [
                        'content' => ['image/png' => ['schema' => ['type' => 'string', 'format' => 'binary']]],
                    ]]],
                    'put' => [
                        'tags' => ['users'],
                        'operationId' => 'setUserAvatar',
                        'requestBody' => ['required' => true, 'content' => [
                            'image/png' => ['schema' => ['type' => 'string', 'format' => 'binary']],
                            'image/jpeg' => ['schema' => ['type' => 'string', 'format' => 'binary']],
                        ]],
                        'responses' => $none,
                    ],
                ],
                '/api/v1/jobs/users-imports' => [
                    'post' => [
                        'tags' => ['users'],
                        'operationId' => 'importUsers',
                        'requestBody' => ['required' => true, 'content' => [
                            'application/x-ndjson' => ['schema' => ['type' => 'string']],
                        ]],
                        'responses' => ['202' => ['content' => [
                            'application/json' => ['schema' => ['type' => 'object']],
                        ]]],
                    ],
                ],
                '/api/v1/roles/{role_id}/users' => [
                    'get' => [
                        'tags' => ['roles'],
                        'operationId' => 'listRoleUsers',
                        'deprecated' => true,
                        'parameters' => [
                            ['name' => 'role_id', 'in' => 'path', 'required' => true, 'schema' => ['type' => 'string']],
                        ],
                        'responses' => $ok('UserPage'),
                    ],
                ],
            ],
            'components' => [
                'securitySchemes' => ['managementToken' => ['type' => 'oauth2', 'flows' => ['clientCredentials' => [
                    'scopes' => ['read:users' => 'View end users', 'delete:users' => 'Delete end users'],
                ]]]],
                'parameters' => [
                    'UserId' => [
                        'name' => 'user_id',
                        'in' => 'path',
                        'required' => true,
                        'schema' => ['type' => 'string'],
                    ],
                ],
                'schemas' => [
                    'User' => [
                        'type' => 'object',
                        'additionalProperties' => false,
                        'required' => ['id', 'email', 'name', 'active', 'status', 'tags', 'app_metadata'],
                        'properties' => [
                            'id' => ['type' => 'string', 'format' => 'uuid'],
                            'email' => ['type' => 'string'],
                            'name' => ['type' => 'string', 'nullable' => true],
                            'age' => ['type' => 'integer'],
                            'score' => ['type' => 'number'],
                            'active' => ['type' => 'boolean'],
                            'status' => ['type' => 'string', 'enum' => ['active', 'blocked']],
                            'tags' => ['type' => 'array', 'items' => ['type' => 'string']],
                            'app_metadata' => ['$ref' => '#/components/schemas/AppMetadata'],
                            'x-legacy' => ['type' => 'string'],
                        ],
                    ],
                    'UserCreate' => [
                        'type' => 'object',
                        'additionalProperties' => false,
                        'required' => ['email'],
                        'properties' => ['email' => ['type' => 'string']],
                    ],
                    'UserPage' => [
                        'type' => 'object',
                        'additionalProperties' => false,
                        'required' => ['items'],
                        'properties' => [
                            'items' => ['type' => 'array', 'items' => ['$ref' => '#/components/schemas/User']],
                        ],
                    ],
                    'AppMetadata' => ['type' => 'object', 'additionalProperties' => true],
                    'Labels' => ['type' => 'object', 'additionalProperties' => ['type' => 'string']],
                    'Nothing' => ['type' => 'object', 'additionalProperties' => false],
                    'Flat' => ['oneOf' => [
                        ['type' => 'string'],
                        ['type' => 'integer'],
                        ['type' => 'boolean'],
                        ['type' => 'array', 'items' => ['type' => 'string']],
                    ]],
                    'Open' => [
                        'type' => 'object',
                        'required' => ['id'],
                        'properties' => ['id' => ['type' => 'string']],
                    ],
                    'Long' => ['type' => 'string', 'enum' => [str_repeat('a', 40), str_repeat('b', 40)]],
                ],
            ],
        ];
    }
}
