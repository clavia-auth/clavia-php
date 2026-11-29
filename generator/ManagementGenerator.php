<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Generator;

use function array_combine;
use function array_key_exists;
use function array_key_first;
use function array_is_list;
use function array_keys;
use function array_map;
use function array_values;
use function count;
use function explode;
use function implode;
use function in_array;
use function is_array;
use function is_bool;
use function is_int;
use function is_string;
use function ksort;
use function lcfirst;
use function ltrim;
use function get_debug_type;
use function preg_match;
use function preg_match_all;
use function preg_quote;
use function preg_split;
use function rtrim;
use function sort;
use function sprintf;
use function str_contains;
use function str_ends_with;
use function str_repeat;
use function str_replace;
use function str_starts_with;
use function strlen;
use function strtolower;
use function strtoupper;
use function substr;
use function trim;
use function ucfirst;

use const PREG_OFFSET_CAPTURE;
use const SORT_STRING;

/**
 * Writes `Clavia\Sdk\Management` from the Management API's OpenAPI document (clavia's
 * `docs/openapi/management-api.yaml`), as PHP a person would write (clavia's `docs/design/sdks.md` §2,
 * _Management API client_):
 *
 * - `Schemas`: every schema of the document as a Psalm array shape (`@psalm-type User = array{…}`). An object whose
 *   `additionalProperties` is `false` is a sealed shape, one that allows more an open one (`...`); a field not
 *   `required` is optional (`name?: string`), a `nullable` one may be `null`, an `enum` is its literals.
 * - `Operations\{Tag}`: one class per tag, one method per `operationId`, named without its tag's noun (`createUser`
 *   under `users` is `create`, `listUserSessions` is `listSessions`), as clavia-js-core's generator names them. Its
 *   arguments are the path parameters in the order of the path, then the body when there is one (with its content
 *   type when it may be several), then the query when there is one.
 * - `ManagementClient`: one method per tag (`users()`), the release it was generated from, and the scopes.
 *
 * What it cannot write so stops it ({@see Refused}): a path outside `/api/v1`, an operation without an
 * `operationId` or a tag, a name that would collide, a parameter in a header or a cookie, a query parameter that is
 * not a scalar, a body that is neither one JSON object nor bytes, two successful answers with a body, `allOf` or
 * `not`, a reference outside the document, a schema that refers to itself.
 *
 * The same document gives the same bytes: nothing depends on the time, the machine or the order of a hash.
 *
 * Example:
 *
 * ```php
 * $generator = new ManagementGenerator(Yaml::parseFile('contract/management-api.yaml'), '0.6.1', $header);
 * foreach ($generator->files() as $path => $contents) {
 *     file_put_contents($path, $contents);       // src/Management/ManagementClient.php, …
 * }
 * ```
 *
 * @psalm-type Parameter = array{name: string, variable: string, required: bool, type: string}
 * @psalm-type Body = array{kind: 'json'|'bytes', required: bool, type: string, types: list<string>}
 * @psalm-type Answer = array{kind: 'json'|'empty'|'bytes', type: string, types: list<string>}
 * @psalm-type Operation = array{
 *     id: string,
 *     name: string,
 *     method: string,
 *     path: string,
 *     summary: string,
 *     deprecated: bool,
 *     scopes: list<list<string>>,
 *     pathParameters: list<Parameter>,
 *     query: list<Parameter>,
 *     body: Body|null,
 *     answer: Answer,
 *     aliases: list<string>,
 * }
 */
final class ManagementGenerator
{
    /** Where every path of the document starts: the Management API's base URL names it. */
    public const string PREFIX = '/api/v1';

    /** Where the files are written, from the repository's root. */
    public const string DIRECTORY = 'src/Management';

    /** The longest line a generated file has (PSR-12 at 120 columns, as phpcs.xml.dist says). */
    private const int WIDTH = 120;

    /** The HTTP methods an operation may have, with their constant in `RequestMethodInterface`. */
    private const array METHODS = [
        'get' => 'METHOD_GET',
        'put' => 'METHOD_PUT',
        'post' => 'METHOD_POST',
        'patch' => 'METHOD_PATCH',
        'delete' => 'METHOD_DELETE',
    ];

    /** Names a generated class, alias or argument may not take: PHP's and Psalm's own, and the generated files'. */
    private const array RESERVED = [
        'abstract', 'and', 'array', 'as', 'binary', 'bool', 'break', 'callable', 'case', 'catch', 'class', 'clone',
        'const', 'continue', 'declare', 'default', 'die', 'do', 'echo', 'else', 'elseif', 'empty', 'enddeclare',
        'endfor', 'endforeach', 'endif', 'endswitch', 'endwhile', 'enum', 'eval', 'exit', 'extends', 'false', 'final',
        'finally', 'float', 'fn', 'for', 'foreach', 'function', 'global', 'goto', 'if', 'implements', 'include',
        'instanceof', 'insteadof', 'int', 'interface', 'invalidargumentexception', 'isset', 'issuerunavailable',
        'iterable', 'list', 'managementclient', 'managementerror', 'managementhttp', 'match', 'mixed', 'namespace',
        'never', 'new', 'null', 'numeric', 'object', 'or', 'parent', 'print', 'private', 'protected', 'public',
        'readonly', 'require', 'requestmethodinterface', 'resource', 'return', 'scalar', 'schemas', 'self', 'static',
        'streaminterface', 'string', 'switch', 'throw', 'trait', 'true', 'try', 'unset', 'use', 'var', 'void',
        'while', 'xor', 'yield',
    ];

    /** The arguments a generated method may have besides its path parameters. */
    private const array ARGUMENTS = ['body', 'contentType', 'query', 'this'];

    /** @var array<string, mixed> */
    private readonly array $schemas;

    /**
     * @param array<array-key, mixed> $document the OpenAPI document, parsed
     * @param string $release the Clavia release it is the document of, such as `0.6.1`
     * @param string $header the license header every PHP file starts with (`.docheader`)
     * @throws Refused when \$release is not a release, or the document has no schemas
     */
    public function __construct(
        private readonly array $document,
        private readonly string $release,
        private readonly string $header,
    ) {
        if (preg_match('/^\d+\.\d+\.\d+$/D', $release) !== 1) {
            throw new Refused(sprintf('"%s" is not a Clavia release, such as 0.6.1.', $release));
        }
        $components = self::map($document['components'] ?? [], 'components');
        $schemas = self::map($components['schemas'] ?? [], 'components.schemas');
        $this->schemas = array_combine(array_map('strval', array_keys($schemas)), array_values($schemas));
    }

    /**
     * Every file, by its path from the repository's root, in a stable order.
     *
     * @return array<string, string>
     * @throws Refused
     */
    public function files(): array
    {
        $this->refuseCycles();
        $resources = $this->resources();
        $files = [self::DIRECTORY . '/Schemas.php' => $this->schemasFile(array_keys($resources))];
        foreach ($resources as $class => [$tag, $operations]) {
            $files[self::DIRECTORY . '/Operations/' . $class . '.php']
                = $this->operationsFile($class, $tag, $operations);
        }
        $files[self::DIRECTORY . '/ManagementClient.php'] = $this->clientFile($resources);
        ksort($files, SORT_STRING);

        return $files;
    }

    // --- The document, read -----------------------------------------------------------------------------------

    /**
     * The operations by the class of their tag, in the order of the document's tags, then of their first operation.
     *
     * @return array<string, array{array<array-key, mixed>, array<string, Operation>}>
     * @throws Refused
     */
    private function resources(): array
    {
        $order = [];
        /** @var mixed $tag */
        foreach (self::list($this->document['tags'] ?? [], 'tags') as $index => $tag) {
            $order[self::text(self::map($tag, "tags[$index]")['name'] ?? null, "tags[$index].name")] = true;
        }
        /** @var array<string, array<string, Operation>> $byTag */
        $byTag = [];
        $ids = [];
        /** @var mixed $item */
        foreach (self::map($this->document['paths'] ?? null, 'paths') as $path => $item) {
            $path = (string) $path;
            if (!str_starts_with($path, self::PREFIX . '/')) {
                throw new Refused(sprintf('%s is outside %s: the base URL would not reach it.', $path, self::PREFIX));
            }
            $item = $this->resolve(self::map($item, $path), $path);
            foreach (array_keys($item) as $key) {
                $key = (string) $key;
                $other = in_array($key, ['parameters', 'summary', 'description'], true);
                if (!array_key_exists($key, self::METHODS) && !$other) {
                    throw new Refused(sprintf('%s: %s is not an operation the generator writes.', $path, $key));
                }
            }
            foreach (array_keys(self::METHODS) as $method) {
                if (!isset($item[$method])) {
                    continue;
                }
                $where = strtoupper($method) . ' ' . $path;
                $operation = self::map($item[$method], $where);
                $id = $operation['operationId'] ?? null;
                $tags = $operation['tags'] ?? null;
                if (!is_string($id) || preg_match('/^[a-z][A-Za-z0-9]*$/D', $id) !== 1) {
                    throw new Refused(sprintf('%s has no operationId the generator can name a method after.', $where));
                }
                if (!is_array($tags) || !isset($tags[0]) || !is_string($tags[0]) || $tags[0] === '') {
                    throw new Refused(sprintf('%s (%s) has no tag.', $where, $id));
                }
                if (isset($ids[$id])) {
                    throw new Refused(sprintf('%s is the operationId of two operations.', $id));
                }
                $ids[$id] = true;
                $tag = $tags[0];
                $order[$tag] ??= true;
                $parameters = [
                    ...self::list($item['parameters'] ?? [], "$path parameters"),
                    ...self::list($operation['parameters'] ?? [], "$id parameters"),
                ];
                $read = $this->operation($id, $tag, $method, $path, $operation, $parameters);
                if (isset($byTag[$tag][$read['name']])) {
                    throw new Refused(sprintf(
                        '%s and %s would both be %s()->%s().',
                        $byTag[$tag][$read['name']]['id'],
                        $id,
                        self::camel($tag),
                        $read['name'],
                    ));
                }
                $byTag[$tag][$read['name']] = $read;
            }
        }

        $resources = [];
        $tags = self::map($this->document['tags'] ?? [], 'tags');
        foreach (array_keys($order) as $tag) {
            if (!isset($byTag[$tag])) {
                continue;
            }
            $class = self::pascal($tag);
            self::name($class, sprintf('The class of the tag %s', $tag));
            if (isset($resources[$class]) || isset($this->schemas[$class])) {
                throw new Refused(sprintf('The tag %s would be the class %s, a name already taken.', $tag, $class));
            }
            $definition = [];
            /** @var mixed $entry */
            foreach ($tags as $entry) {
                if (is_array($entry) && ($entry['name'] ?? null) === $tag) {
                    $definition = $entry;
                }
            }
            $resources[$class] = [$definition + ['name' => $tag], $byTag[$tag]];
        }

        return $resources;
    }

    /**
     * @param array<array-key, mixed> $operation
     * @param list<mixed> $parameters
     * @return Operation
     * @throws Refused
     */
    private function operation(
        string $id,
        string $tag,
        string $method,
        string $path,
        array $operation,
        array $parameters,
    ): array {
        $aliases = [];
        $declared = [];
        /** @var mixed $parameter */
        foreach ($parameters as $index => $parameter) {
            $parameter = $this->resolve(self::map($parameter, "$id parameters[$index]"), $id);
            $name = self::text($parameter['name'] ?? null, "$id parameters[$index].name");
            $in = self::text($parameter['in'] ?? null, "$id $name.in");
            if ($in !== 'path' && $in !== 'query') {
                throw new Refused(sprintf(
                    '%s: %s is a %s parameter; only path and query parameters are written.',
                    $id,
                    $name,
                    $in,
                ));
            }
            // An operation's own parameter replaces its path's of the same name and place (OpenAPI 3.0 §4.7.9).
            $declared[$in . ' ' . $name] = $parameter;
        }

        $pathParameters = [];
        preg_match_all('/\{([^}]*)\}/', $path, $matches);
        $variables = [];
        foreach ($matches[1] as $name) {
            $parameter = $declared['path ' . $name] ?? null;
            if ($parameter === null) {
                throw new Refused(sprintf('%s: {%s} is not a declared path parameter.', $id, $name));
            }
            if ($this->scalar($parameter, "$id {$name}")[1] !== 'string') {
                throw new Refused(sprintf('%s: the path parameter %s is not a string.', $id, $name));
            }
            $variable = self::camel($name);
            if (in_array($variable, self::ARGUMENTS, true) || isset($variables[$variable])) {
                throw new Refused(sprintf(
                    '%s: the path parameter %s would be the argument $%s, taken.',
                    $id,
                    $name,
                    $variable,
                ));
            }
            self::name($variable, "$id: the path parameter $name");
            $variables[$variable] = true;
            $pathParameters[] = ['name' => $name, 'variable' => $variable, 'required' => true, 'type' => 'string'];
            unset($declared['path ' . $name]);
        }
        $query = [];
        foreach ($declared as $key => $parameter) {
            [$in, $name] = explode(' ', $key, 2) + ['', ''];
            if ($in === 'path') {
                throw new Refused(sprintf('%s: the path parameter %s is not in the path.', $id, $name));
            }
            $query[] = [
                'name' => $name,
                'variable' => $name,
                'required' => ($parameter['required'] ?? false) === true,
                'type' => $this->scalar($parameter, "$id $name", $aliases)[0],
            ];
        }

        return [
            'id' => $id,
            'name' => self::methodName($id, $tag),
            'method' => $method,
            'path' => $path,
            'summary' => trim(self::text($operation['summary'] ?? $id, "$id summary")),
            'deprecated' => ($operation['deprecated'] ?? false) === true,
            'scopes' => self::scopes($operation, $id),
            'pathParameters' => $pathParameters,
            'query' => $query,
            'body' => $this->body($operation, $id, $aliases),
            'answer' => $this->answer($operation, $id, $aliases),
            'aliases' => self::sorted($aliases),
        ];
    }

    /**
     * The Psalm type of a parameter, and its JSON type, which must be a scalar: a string, a number, a boolean, or one
     * of their `enum`s.
     *
     * @param array<array-key, mixed> $parameter
     * @param array<string, true> $aliases
     * @return array{string, 'string'|'integer'|'number'|'boolean'}
     * @throws Refused
     */
    private function scalar(array $parameter, string $where, array &$aliases = []): array
    {
        $schema = self::map($parameter['schema'] ?? null, "$where schema");
        $resolved = $schema;
        $seen = [];
        while (isset($resolved['$ref'])) {
            $name = $this->schemaName(self::text($resolved['$ref'], "$where \$ref"), $where);
            if (isset($seen[$name])) {
                throw new Refused(sprintf('%s refers to itself.', $name));
            }
            $seen[$name] = true;
            $resolved = self::map($this->schemas[$name], $name);
        }
        /** @var mixed $type */
        $type = $resolved['type'] ?? null;
        if ($type === null && is_array($resolved['enum'] ?? null)) {
            // An enum without a type: of strings, or of integers.
            $type = 'string';
            /** @var mixed $value */
            foreach ($resolved['enum'] as $value) {
                if (!is_string($value)) {
                    $type = is_int($value) ? 'integer' : null;
                    break;
                }
            }
        }
        if ($type !== 'string' && $type !== 'integer' && $type !== 'number' && $type !== 'boolean') {
            throw new Refused(sprintf(
                '%s is not a scalar: a query or path parameter is a string, a number or a boolean.',
                $where,
            ));
        }

        return [$this->type($schema, 0, $where, $aliases), $type];
    }

    /**
     * @param array<array-key, mixed> $operation
     * @param array<string, true> $aliases
     * @return Body|null
     * @throws Refused
     */
    private function body(array $operation, string $id, array &$aliases): ?array
    {
        if (!isset($operation['requestBody'])) {
            return null;
        }
        $body = $this->resolve(self::map($operation['requestBody'], "$id requestBody"), $id);
        $content = self::map($body['content'] ?? null, "$id requestBody.content");
        $required = ($body['required'] ?? false) === true;
        $types = array_map('strval', array_keys($content));
        if ($types === []) {
            throw new Refused(sprintf('%s: a body with no content type.', $id));
        }
        if ($types === ['application/json']) {
            $schema = self::map(self::map($content['application/json'], $id)['schema'] ?? null, "$id body schema");
            if (!$this->isObject($schema)) {
                throw new Refused(sprintf('%s: a JSON body that is not an object.', $id));
            }

            return [
                'kind' => 'json',
                'required' => $required,
                'type' => $this->type($schema, 0, "$id body", $aliases),
                'types' => $types,
            ];
        }
        /** @var mixed $media */
        foreach ($content as $type => $media) {
            if (self::isJson((string) $type) || !$this->isBytes(self::map($media, "$id $type"))) {
                throw new Refused(
                    sprintf('%s: a body in %s, neither one JSON object nor bytes.', $id, implode(', ', $types)),
                );
            }
        }

        return ['kind' => 'bytes', 'required' => $required, 'type' => 'StreamInterface|string', 'types' => $types];
    }

    /**
     * @param array<array-key, mixed> $operation
     * @param array<string, true> $aliases
     * @return Answer
     * @throws Refused
     */
    private function answer(array $operation, string $id, array &$aliases): array
    {
        $found = null;
        $responses = self::map($operation['responses'] ?? null, "$id responses");
        $codes = array_map('strval', array_keys($responses));
        sort($codes, SORT_STRING);
        foreach ($codes as $code) {
            if (preg_match('/^2\d\d$/D', $code) !== 1) {
                continue;
            }
            // YAML reads `'200':` as the integer 200, and PHP keeps it so.
            /** @var mixed $response */
            $response = $responses[$code] ?? $responses[(int) $code] ?? null;
            $response = $this->resolve(self::map($response, "$id $code"), $id);
            $content = self::map($response['content'] ?? [], "$id $code content");
            if ($found !== null && ($content !== [] || $found !== [])) {
                throw new Refused(sprintf('%s has two successful answers, and one has a body.', $id));
            }
            $found = $content;
        }
        if ($found === null) {
            throw new Refused(sprintf('%s has no successful answer.', $id));
        }
        if ($found === []) {
            return ['kind' => 'empty', 'type' => 'void', 'types' => []];
        }
        $types = array_map('strval', array_keys($found));
        if (count($types) === 1 && self::isJson($types[0])) {
            $schema = self::map(self::map($found[$types[0]], $id)['schema'] ?? null, "$id answer schema");
            if (!$this->isObject($schema) && ($this->resolveSchema($schema)['type'] ?? null) !== 'array') {
                throw new Refused(sprintf('%s: a JSON answer that is neither an object nor a list.', $id));
            }

            return ['kind' => 'json', 'type' => $this->type($schema, 0, "$id answer", $aliases), 'types' => $types];
        }
        /** @var mixed $media */
        foreach ($found as $type => $media) {
            if (self::isJson((string) $type) || !$this->isBytes(self::map($media, "$id $type"))) {
                throw new Refused(
                    sprintf('%s: an answer in %s, neither one JSON value nor bytes.', $id, implode(', ', $types)),
                );
            }
        }

        return ['kind' => 'bytes', 'type' => 'Binary', 'types' => $types];
    }

    /**
     * The scopes the operation's token needs: each list one way to be allowed.
     *
     * @param array<array-key, mixed> $operation
     * @return list<list<string>>
     */
    private static function scopes(array $operation, string $id): array
    {
        $ways = [];
        /** @var mixed $requirement */
        foreach (self::list($operation['security'] ?? [], "$id security") as $requirement) {
            /** @var mixed $scopes */
            foreach (self::map($requirement, "$id security") as $scopes) {
                $ways[] = array_map(
                    static fn (mixed $scope): string => self::text($scope, "$id scope"),
                    self::list($scopes, "$id scopes"),
                );
            }
        }

        return $ways;
    }

    /**
     * Whether the media type's schema is bytes: a string.
     *
     * @param array<array-key, mixed> $media
     */
    private function isBytes(array $media): bool
    {
        $schema = $this->resolveSchema(self::map($media['schema'] ?? [], 'schema'));

        return ($schema['type'] ?? null) === 'string';
    }

    /** @param array<array-key, mixed> $schema */
    private function isObject(array $schema): bool
    {
        $schema = $this->resolveSchema($schema);

        return ($schema['type'] ?? null) === 'object' || (!isset($schema['type']) && isset($schema['properties']));
    }

    /**
     * \$schema, its references followed.
     *
     * @param array<array-key, mixed> $schema
     * @return array<array-key, mixed>
     */
    private function resolveSchema(array $schema): array
    {
        $seen = [];
        while (isset($schema['$ref'])) {
            $name = $this->schemaName(self::text($schema['$ref'], '$ref'), '$ref');
            if (isset($seen[$name])) {
                throw new Refused(sprintf('%s refers to itself.', $name));
            }
            $seen[$name] = true;
            $schema = self::map($this->schemas[$name], $name);
        }

        return $schema;
    }

    /**
     * \$value, or the component it refers to (`#/components/parameters/UserId`), followed until it is no reference.
     *
     * @param array<array-key, mixed> $value
     * @return array<array-key, mixed>
     * @throws Refused
     */
    private function resolve(array $value, string $where): array
    {
        $seen = [];
        while (isset($value['$ref'])) {
            $ref = self::text($value['$ref'], "$where \$ref");
            if (preg_match('~^#/components/([A-Za-z]+)/([A-Za-z0-9._-]+)$~D', $ref, $match) !== 1) {
                throw new Refused(sprintf('%s: %s is a reference outside the document\'s components.', $where, $ref));
            }
            if (isset($seen[$ref])) {
                throw new Refused(sprintf('%s refers to itself.', $ref));
            }
            $seen[$ref] = true;
            $components = self::map($this->document['components'] ?? null, 'components');
            $value = self::map(self::map($components[$match[1]] ?? null, $match[1])[$match[2]] ?? null, $ref);
        }

        return $value;
    }

    /** The name of the schema \$ref refers to (`#/components/schemas/User`), which must exist. */
    private function schemaName(string $ref, string $where): string
    {
        if (preg_match('~^#/components/schemas/([A-Za-z0-9_]+)$~D', $ref, $match) !== 1) {
            throw new Refused(sprintf('%s: %s is not a reference to one of the document\'s schemas.', $where, $ref));
        }
        if (!array_key_exists($match[1], $this->schemas)) {
            throw new Refused(sprintf('%s: %s is no schema of the document.', $where, $ref));
        }

        return $match[1];
    }

    /**
     * Refuses a schema that refers to itself, directly or through others: Psalm cannot name a type in its own
     * definition.
     *
     * @throws Refused
     */
    private function refuseCycles(): void
    {
        $refers = [];
        /** @var mixed $schema */
        foreach ($this->schemas as $name => $schema) {
            $found = [];
            self::references($schema, $found);
            $refers[$name] = $found;
        }
        $done = [];
        foreach (array_keys($refers) as $start) {
            $this->visit($start, $refers, [], $done);
        }
    }

    /**
     * @param array<string, array<string, true>> $refers
     * @param array<string, true> $path
     * @param array<string, true> $done
     */
    private function visit(string $name, array $refers, array $path, array &$done): void
    {
        if (isset($path[$name])) {
            throw new Refused(sprintf(
                'The schema %s refers to itself (%s): Psalm cannot write it.',
                $name,
                implode(' > ', [...array_keys($path), $name]),
            ));
        }
        if (isset($done[$name])) {
            return;
        }
        $path[$name] = true;
        foreach (array_keys($refers[$name] ?? []) as $next) {
            $this->visit($next, $refers, $path, $done);
        }
        $done[$name] = true;
    }

    /**
     * The schemas \$value refers to, anywhere in it.
     *
     * @param array<string, true> $found
     */
    private static function references(mixed $value, array &$found): void
    {
        if (!is_array($value)) {
            return;
        }
        /** @var mixed $ref */
        $ref = $value['$ref'] ?? null;
        if (is_string($ref) && preg_match('~^#/components/schemas/([A-Za-z0-9_]+)$~D', $ref, $match) === 1) {
            $found[$match[1]] = true;
        }
        /** @var mixed $child */
        foreach ($value as $child) {
            self::references($child, $found);
        }
    }

    // --- Psalm types ----------------------------------------------------------------------------------------------

    /**
     * The Psalm type of \$schema, on as many lines as it needs, each after the first \$indent spaces in. A schema it
     * refers to is named by its alias, and added to \$aliases.
     *
     * @param array<array-key, mixed> $schema
     * @param array<string, true> $aliases
     * @throws Refused
     */
    private function type(array $schema, int $indent, string $where, array &$aliases): string
    {
        if (isset($schema['$ref'])) {
            $name = $this->schemaName(self::text($schema['$ref'], "$where \$ref"), $where);
            $aliases[$name] = true;

            return $name;
        }
        foreach (['allOf', 'not'] as $keyword) {
            if (isset($schema[$keyword])) {
                throw new Refused(sprintf('%s: %s is not written as a Psalm type.', $where, $keyword));
            }
        }
        $nullable = ($schema['nullable'] ?? false) === true;
        if (isset($schema['enum'])) {
            $members = [];
            /** @var mixed $value */
            foreach (self::list($schema['enum'], "$where enum") as $value) {
                $members[] = self::literal($value, $where);
            }
            if ($nullable && !in_array('null', $members, true)) {
                $members[] = 'null';
            }

            return $this->union($members, $indent);
        }
        if (isset($schema['oneOf']) || isset($schema['anyOf'])) {
            $members = [];
            /** @var mixed $member */
            foreach (self::list($schema['oneOf'] ?? $schema['anyOf'], "$where oneOf") as $index => $member) {
                $members[] = $this->type(self::map($member, "$where oneOf[$index]"), $indent, $where, $aliases);
            }
            if ($nullable) {
                $members[] = 'null';
            }

            return $this->union($members, $indent);
        }
        /** @var mixed $type */
        $type = $schema['type'] ?? (isset($schema['properties']) ? 'object' : null);
        $written = match ($type) {
            'string' => ($schema['format'] ?? null) === 'binary'
                ? throw new Refused(sprintf('%s: bytes inside a JSON document.', $where))
                : 'string',
            'integer' => 'int',
            'number' => 'float|int',
            'boolean' => 'bool',
            'array' => 'list<' . $this->type(
                self::map($schema['items'] ?? [], "$where items"),
                $indent,
                "$where items",
                $aliases,
            ) . '>',
            'object' => $this->shape($schema, $indent, $where, $aliases),
            null => 'mixed',
            default => throw new Refused(sprintf('%s: the type %s is not written.', $where, self::show($type))),
        };

        return $nullable && $written !== 'mixed' ? $this->union([$written, 'null'], $indent) : $written;
    }

    /**
     * An object: a shape of its properties, sealed unless more are allowed; a map when it names none.
     *
     * @param array<array-key, mixed> $schema
     * @param array<string, true> $aliases
     */
    private function shape(array $schema, int $indent, string $where, array &$aliases): string
    {
        $properties = self::map($schema['properties'] ?? [], "$where properties");
        /** @var mixed $more */
        $more = $schema['additionalProperties'] ?? true;
        if ($properties === []) {
            if ($more === false) {
                return 'array<never, never>';
            }

            return is_array($more)
                ? 'array<string, ' . $this->type($more, $indent, "$where additionalProperties", $aliases) . '>'
                : 'array<string, mixed>';
        }
        $required = array_map(
            static fn (mixed $name): string => self::text($name, "$where required"),
            self::list($schema['required'] ?? [], "$where required"),
        );
        $inner = str_repeat(' ', $indent + 4);
        $lines = ['array{'];
        /** @var mixed $property */
        foreach ($properties as $name => $property) {
            $name = (string) $name;
            $key = preg_match('/^[A-Za-z_][A-Za-z0-9_]*$/D', $name) === 1 ? $name : self::quote($name, $where);
            $type = $this->type(self::map($property, "$where.$name"), $indent + 4, "$where.$name", $aliases);
            $lines[] = $inner . $key . (in_array($name, $required, true) ? '' : '?') . ': ' . $type . ',';
        }
        foreach ($required as $name) {
            if (!array_key_exists($name, $properties)) {
                throw new Refused(sprintf('%s requires %s, which it does not describe.', $where, $name));
            }
        }
        if ($more !== false) {
            $lines[] = $inner . '...';
        }
        $lines[] = str_repeat(' ', $indent) . '}';

        return implode("\n", $lines);
    }

    /**
     * \$members joined by `|`: on one line when it fits, else one per line, in parentheses (Psalm reads a type over
     * several lines only inside brackets).
     *
     * @param list<string> $members
     */
    private function union(array $members, int $indent): string
    {
        $line = implode('|', $members);
        if (str_contains($line, "\n") || $indent + strlen($line) <= self::WIDTH - 50) {
            return $line;
        }
        $inner = str_repeat(' ', $indent + 4);

        return "(\n" . $inner . implode("\n" . $inner . '|', $members) . "\n" . str_repeat(' ', $indent) . ')';
    }

    private static function literal(mixed $value, string $where): string
    {
        return match (true) {
            is_string($value) => self::quote($value, $where),
            is_int($value) => (string) $value,
            is_bool($value) => $value ? 'true' : 'false',
            $value === null => 'null',
            default => throw new Refused(
                sprintf('%s: an enum value that is not a string, an integer or a boolean.', $where),
            ),
        };
    }

    /** \$value as a Psalm literal string, refused when a docblock could not hold it. */
    private static function quote(string $value, string $where): string
    {
        if (preg_match('/^[\x20-\x7E]*$/D', $value) !== 1 || str_contains($value, '*/')) {
            throw new Refused(sprintf('%s: "%s" cannot be written in a docblock.', $where, $value));
        }

        return "'" . str_replace(['\\', "'"], ['\\\\', "\\'"], $value) . "'";
    }

    // --- The files ------------------------------------------------------------------------------------------------

    /** @param list<string> $classes */
    private function schemasFile(array $classes): string
    {
        $tags = [];
        /** @var mixed $schema */
        foreach ($this->schemas as $name => $schema) {
            self::name($name, sprintf('The schema %s', $name));
            if (in_array($name, $classes, true)) {
                throw new Refused(sprintf('The schema %s has the name of an operations class.', $name));
            }
            $aliases = [];
            $type = $this->type(self::map($schema, $name), 0, $name, $aliases);
            $tags[] = '@psalm-type ' . $name . ' = ' . $type;
        }
        $first = isset($this->schemas['User']) ? 'User' : (array_key_first($this->schemas) ?? 'User');

        return $this->php('Clavia\Sdk\Management', [], self::docblock([
            self::wrap(sprintf(
                'The schemas of the Management API of Clavia %s, as Psalm array shapes: what each operation of '
                . '{@see ManagementClient} takes and answers. A field that is not required may be left out '
                . '(`name?:`), a sealed shape takes no field it does not name, and one that ends with `...` may '
                . 'hold more.',
                $this->release,
            ), 0),
            '',
            'Generated by `composer contract` from `contract/management-api.yaml`: do not edit.',
            '',
            'Example:',
            '',
            '```php',
            '$user = $clavia->users()->get($userId);     // User: $user[\'email\'], $user[\'name\'] (string|null)',
            '```',
            '',
            'A class of the application names one in its own docblock, after the tag that imports it:',
            '`@psalm-import-type ' . $first . ' from \Clavia\Sdk\Management\Schemas`.',
            '',
            ...$tags,
        ], 0) . "final class Schemas\n{\n    private function __construct()\n    {\n    }\n}\n");
    }

    /**
     * @param array<array-key, mixed> $tag
     * @param array<string, Operation> $operations
     */
    private function operationsFile(string $class, array $tag, array $operations): string
    {
        $name = self::text($tag['name'] ?? '', 'tag');
        $display = self::display($tag);
        $uses = [
            'Clavia\Sdk\Internal\ManagementHttp' => true,
            'Clavia\Sdk\IssuerUnavailable' => true,
            'Clavia\Sdk\Management\ManagementError' => true,
            'Fig\Http\Message\RequestMethodInterface' => true,
        ];
        $aliases = [];
        $methods = [];
        foreach ($operations as $operation) {
            foreach ($operation['aliases'] as $alias) {
                $aliases[$alias] = true;
            }
            if ($operation['pathParameters'] !== []) {
                $uses['InvalidArgumentException'] = true;
            }
            if ($operation['body'] !== null && $operation['body']['kind'] === 'bytes') {
                $uses['Psr\Http\Message\StreamInterface'] = true;
            }
            if ($operation['answer']['kind'] === 'bytes') {
                $uses['Clavia\Sdk\Management\Binary'] = true;
            }
            $methods[] = $this->method($operation);
        }
        if ($aliases !== []) {
            $uses['Clavia\Sdk\Management\Schemas'] = true;
        }
        $first = $operations[array_key_first($operations) ?? '']
            ?? throw new Refused(sprintf('The tag %s has no operation.', $name));
        $example = sprintf(
            '$answer = $clavia->%s()->%s(%s);',
            self::camel($name),
            $first['name'],
            implode(', ', self::arguments($first)),
        );
        if ($first['answer']['kind'] === 'empty') {
            $example = substr($example, strlen('$answer = '));
        }

        $lines = [
            self::wrap(sprintf(
                'The `%s` operations%s of the Management API of Clavia %s: `$clavia->%s()`.',
                $name,
                $display,
                $this->release,
                self::camel($name),
            ), 0),
            '',
            'Generated by `composer contract` from `contract/management-api.yaml`: do not edit.',
            '',
            'Example:',
            '',
            '```php',
            $example,
            '```',
        ];
        if ($aliases !== []) {
            $lines[] = '';
            foreach (self::sorted($aliases) as $alias) {
                $lines[] = '@psalm-import-type ' . $alias . ' from Schemas';
            }
        }

        return $this->php(
            'Clavia\Sdk\Management\Operations',
            self::sorted($uses),
            self::docblock($lines, 0)
            . "final readonly class $class\n{\n"
            . "    /** Made by {@see \\Clavia\\Sdk\\Management\\ManagementClient::" . self::camel($name) . "()}. */\n"
            . "    public function __construct(private ManagementHttp \$http)\n    {\n    }\n\n"
            . implode("\n", $methods)
            . "}\n",
        );
    }

    /** @param Operation $operation */
    private function method(array $operation): string
    {
        $lines = [self::wrap(rtrim($operation['summary'], '.') . '.', 4), ''];
        $at = sprintf('`%s %s` (`%s`)', strtoupper($operation['method']), $operation['path'], $operation['id']);
        $scopes = array_map(
            static fn (array $way): string => implode(' and ', array_map(self::code(...), $way)),
            $operation['scopes'],
        );
        $lines[] = self::wrap($at . ($scopes === [] ? '.' : ', with ' . implode(' or ', $scopes) . '.'), 4);
        if ($operation['deprecated']) {
            $lines[] = '';
            $lines[] = '@deprecated The document marks this operation deprecated.';
        }
        $lines[] = '';

        $signature = [];
        foreach ($operation['pathParameters'] as $parameter) {
            $signature[] = 'string $' . $parameter['variable'];
        }
        $body = $operation['body'];
        $query = $operation['query'];
        $queryType = $query === [] ? null : $this->queryType($query);
        $queryRequired = false;
        foreach ($query as $parameter) {
            $queryRequired = $queryRequired || $parameter['required'];
        }
        $contentTypes = $body !== null && $body['kind'] === 'bytes' && count($body['types']) > 1;
        if ($body !== null) {
            $later = $contentTypes || $queryRequired;
            if ($body['kind'] === 'json') {
                $lines[] = '@param ' . $body['type'] . ($body['required'] ? '' : '|null') . ' $body';
                $signature[] = ($body['required'] ? 'array $body' : '?array $body' . ($later ? '' : ' = null'));
            } else {
                $lines[] = '@param StreamInterface|string' . ($body['required'] ? '' : '|null')
                    . ' $body the bytes, as ' . implode(', ', $body['types']);
                $signature[] = ($body['required'] ? '' : '?') . 'StreamInterface|string $body'
                    . ($body['required'] || $later ? '' : ' = null');
            }
        }
        if ($contentTypes) {
            $lines[] = '@param ' . implode('|', array_map(self::literalType(...), $body['types'])) . ' $contentType';
            $signature[] = 'string $contentType';
        }
        if ($queryType !== null) {
            $lines[] = '@param ' . $queryType . ' $query';
            $signature[] = 'array $query' . ($queryRequired ? '' : ' = []');
        }
        $answer = $operation['answer'];
        if ($answer['kind'] === 'json') {
            $lines[] = '@return ' . $answer['type'];
        }
        $lines[] = '@throws ManagementError when the API refuses the call, or cannot be reached';
        $lines[] = '@throws IssuerUnavailable when the issuer gives no token';
        if ($operation['pathParameters'] !== []) {
            $lines[] = '@throws InvalidArgumentException when a path parameter names no one resource; nothing is sent';
        }

        $returns = match ($answer['kind']) {
            'json' => 'array',
            'empty' => 'void',
            'bytes' => 'Binary',
        };
        $head = '    public function ' . $operation['name'] . '(' . implode(', ', $signature) . '): ' . $returns;
        if (strlen($head) > self::WIDTH) {
            $head = '    public function ' . $operation['name'] . "(\n        " . implode(",\n        ", $signature)
                . ",\n    ): " . $returns;
            $open = " {\n";
        } else {
            $open = "\n    {\n";
        }

        $call = [
            self::quote($operation['id'], 'operationId'),
            'RequestMethodInterface::' . self::METHODS[$operation['method']],
            self::quote($operation['path'], 'path'),
        ];
        if ($operation['pathParameters'] !== []) {
            $call[] = '[' . implode(', ', array_map(
                static fn (array $p): string => self::quote($p['name'], 'name') . ' => $' . $p['variable'],
                $operation['pathParameters'],
            )) . ']';
        }
        if ($queryType !== null) {
            $call[] = 'query: $query';
        }
        if ($body !== null) {
            if ($body['kind'] === 'json') {
                $call[] = 'body: $body';
            } else {
                $call[] = 'bytes: $body';
                $call[] = 'contentType: ' . ($contentTypes ? '$contentType' : self::quote($body['types'][0], 'type'));
            }
        }
        if ($answer['kind'] === 'bytes') {
            $call[] = 'accept: [' . implode(', ', array_map(self::literalType(...), $answer['types'])) . ']';
        }
        $helper = match ($answer['kind']) {
            'json' => 'json',
            'empty' => 'empty',
            'bytes' => 'binary',
        };
        $invocation = '$this->http->' . $helper . "(\n"
            . implode('', array_map(static fn (string $argument): string => "            $argument,\n", $call))
            . "        );\n";
        $statements = match ($answer['kind']) {
            'json' => self::docblock(['@var ' . $answer['type'] . ' $answer'], 8)
                . '        $answer = ' . $invocation . "\n        return \$answer;\n",
            'empty' => '        ' . $invocation,
            'bytes' => '        return ' . $invocation,
        };

        return self::docblock($lines, 4) . $head . $open . $statements . "    }\n";
    }

    /**
     * The query's shape: on one line when it fits.
     *
     * @param list<Parameter> $query
     */
    private function queryType(array $query): string
    {
        $members = [];
        foreach ($query as $parameter) {
            $key = preg_match('/^[A-Za-z_][A-Za-z0-9_]*$/D', $parameter['name']) === 1
                ? $parameter['name']
                : self::quote($parameter['name'], 'query');
            $members[] = $key . ($parameter['required'] ? '' : '?') . ': ' . $parameter['type'];
        }
        $line = 'array{' . implode(', ', $members) . '}';
        if (!str_contains($line, "\n") && strlen($line) <= self::WIDTH - 30) {
            return $line;
        }
        $lines = ['array{'];
        foreach ($members as $member) {
            $lines[] = '    ' . str_replace("\n", "\n    ", $member) . ',';
        }
        $lines[] = '}';

        return implode("\n", $lines);
    }

    /** @param array<string, array{array<array-key, mixed>, array<string, Operation>}> $resources */
    private function clientFile(array $resources): string
    {
        $scopes = [];
        $components = self::map($this->document['components'] ?? [], 'components');
        $schemes = self::map($components['securitySchemes'] ?? [], 'securitySchemes');
        /** @var mixed $flow */
        foreach (self::map($schemes['managementToken'] ?? [], 'managementToken')['flows'] ?? [] as $flow) {
            /** @var mixed $description */
            foreach (self::map(self::map($flow, 'flow')['scopes'] ?? [], 'scopes') as $scope => $description) {
                $scopes[(string) $scope] = self::text($description, "scope $scope");
            }
        }
        if ($scopes === []) {
            throw new Refused('The document defines no scope for managementToken.');
        }
        $constant = [];
        foreach ($scopes as $scope => $description) {
            $line = '        ' . self::phpString($scope) . ' => ' . self::phpString($description) . ',';
            $constant[] = strlen($line) <= self::WIDTH
                ? $line
                : '        ' . self::phpString($scope) . "\n            => " . self::phpString($description) . ',';
        }

        $uses = ['Clavia\Sdk\Internal\ManagementHttp' => true, 'InvalidArgumentException' => true];
        $accessors = [];
        foreach ($resources as $class => [$tag, $operations]) {
            $uses['Clavia\Sdk\Management\Operations\\' . $class] = true;
            $name = self::text($tag['name'] ?? '', 'tag');
            $display = self::display($tag);
            $accessors[] = sprintf(
                "    /** The `%s` operations%s: %d of them. */\n    public function %s(): %s\n    {\n"
                . "        return new %s(\$this->http);\n    }\n",
                $name,
                $display,
                count($operations),
                self::camel($name),
                $class,
                $class,
            );
        }
        $release = $this->release;
        $docblock = self::docblock([
            self::wrap(
                'Clavia\'s Management API (clavia\'s `docs/design/sdks.md` §5.7): one method per operation of the '
                . "document of Clavia $release, grouped by tag, such as `\$clavia->users()->create([...])`. Every "
                . 'call takes the client\'s own token ({@see ClientCredentials}), and answers what the API answered, '
                . 'as the array shapes of {@see Schemas} say, or throws a {@see ManagementError}. A `401` with an '
                . 'expired or refused token takes a new token and is sent again, once; nothing else is retried (a '
                . '`429` is the caller\'s to wait out, its `retryAfter`), and no redirect is followed. Server-side '
                . 'only: the token is the client\'s own.',
                0,
            ),
            '',
            'Generated by `composer contract` from `contract/management-api.yaml`: do not edit.',
            '',
            'Example:',
            '',
            '```php',
            '$discovery = new Discovery(Issuer::fromUrl(\'https://auth.example.com\'), $psr18Client, $psr17, $psr17);',
            '$audience = \'https://management.example.com/api/v1/\';    // its identifier, with its slash',
            '$clavia = new ManagementClient(',
            '    \'https://management.example.com/api/v1\',',
            '    new ClientCredentials($discovery, $audience, $clientId, $clientSecret),',
            ');',
            '',
            '$user = $clavia->users()->create([\'email\' => \'ada@example.com\', \'name\' => \'Ada\']);',
            '$page = $clavia->users()->list([\'q\' => \'ada\', \'per_page\' => 20]);',
            '$clavia->users()->update($user[\'id\'], [\'name\' => \'Ada Lovelace\']);',
            '```',
        ], 0);

        return $this->php(
            'Clavia\Sdk\Management',
            self::sorted($uses),
            $docblock
            . "final readonly class ManagementClient\n{\n"
            . "    /** The Clavia release whose Management API this client is generated from. */\n"
            . "    public const string RELEASE = " . self::phpString($release) . ";\n\n"
            . "    /** Every scope the Management API defines, with what it allows. */\n"
            . "    public const array SCOPES = [\n" . implode("\n", $constant) . "\n    ];\n\n"
            . "    private ManagementHttp \$http;\n\n"
            . "    /**\n"
            . "     * @param string \$baseUrl the Management API's URL, as given, never worked out from the issuer:\n"
            . "     *        `https://management.example.com/api/v1`, https (plain http to this machine only, in\n"
            . "     *        development, as the issuer), ending with `/api/v1`, with no query, fragment or\n"
            . "     *        credentials\n"
            . "     * @throws InvalidArgumentException when \\\$baseUrl is not such a URL\n"
            . "     */\n"
            . "    public function __construct(string \$baseUrl, ClientCredentials \$credentials)\n    {\n"
            . "        \$this->http = new ManagementHttp(\$baseUrl, \$credentials);\n    }\n\n"
            . implode("\n", $accessors)
            . "}\n",
        );
    }

    /**
     * A PHP file: the header, the namespace, the imports (classes, in order), then \$body.
     *
     * @param list<string> $uses
     */
    private function php(string $namespace, array $uses, string $body): string
    {
        $imports = implode('', array_map(static fn (string $use): string => "use $use;\n", $uses));

        return "<?php\n\n" . $this->header . "\ndeclare(strict_types=1);\n\nnamespace $namespace;\n\n"
            . ($imports === '' ? '' : $imports . "\n") . $body;
    }

    /**
     * A docblock of \$lines, \$indent spaces in, each line holding its own line breaks.
     *
     * @param list<string> $lines
     */
    private static function docblock(array $lines, int $indent): string
    {
        $pad = str_repeat(' ', $indent);
        if (count($lines) === 1 && !str_contains($lines[0], "\n") && $indent + strlen($lines[0]) + 7 <= self::WIDTH) {
            if (str_contains($lines[0], '*/')) {
                throw new Refused(sprintf('"%s" would end a docblock.', $lines[0]));
            }

            return $pad . '/** ' . $lines[0] . " */\n";
        }
        $out = $pad . "/**\n";
        foreach ($lines as $line) {
            foreach (explode("\n", $line) as $part) {
                if (str_contains($part, '*/')) {
                    throw new Refused(sprintf('"%s" would end a docblock.', $part));
                }
                $out .= $pad . ($part === '' ? " *\n" : ' * ' . $part . "\n");
            }
        }

        return $out . $pad . " */\n";
    }

    /** \$text broken between words into lines that fit a docblock \$indent spaces in. */
    private static function wrap(string $text, int $indent): string
    {
        $width = self::WIDTH - $indent - 3;
        $lines = [];
        $line = '';
        // An inline tag ({@see Schemas}) is kept on one line.
        preg_match_all('/[^\s{]*\{@[^}]*\}\S*|\S+/', $text, $words);
        foreach ($words[0] as $word) {
            if ($line !== '' && strlen($line) + 1 + strlen($word) > $width) {
                $lines[] = $line;
                $line = $word;
            } else {
                $line = $line === '' ? $word : $line . ' ' . $word;
            }
        }
        $lines[] = $line;

        return implode("\n", $lines);
    }

    /**
     * The arguments of an example call: the path parameters as variables, then the body and the query when required.
     *
     * @param Operation $operation
     * @return list<string>
     */
    private static function arguments(array $operation): array
    {
        $arguments = array_map(static fn (array $p): string => '$' . $p['variable'], $operation['pathParameters']);
        if ($operation['body'] !== null && $operation['body']['required']) {
            $arguments[] = '$body';
        }

        return $arguments;
    }

    // --- Names ----------------------------------------------------------------------------------------------------

    /** `createUser` under `users` is `create`; `listRoleUsers` under `roles` is `listUsers`. */
    private static function methodName(string $operationId, string $tag): string
    {
        $plural = self::pascal($tag);
        $singular = str_ends_with($plural, 's') ? substr($plural, 0, -1) : $plural;
        foreach ([$plural, $singular] as $noun) {
            $pattern = '/(?<=[a-z])' . preg_quote($noun, '/') . '(?=[A-Z]|$)/';
            if (preg_match($pattern, $operationId, $match, PREG_OFFSET_CAPTURE) === 1 && $match[0][1] > 0) {
                $at = $match[0][1];

                return substr($operationId, 0, $at) . substr($operationId, $at + strlen($noun));
            }
        }

        return $operationId;
    }

    /** `resource-servers` is `ResourceServers`. */
    private static function pascal(string $name): string
    {
        $words = preg_split('/[-_\s]+/', $name) ?: [];

        return implode('', array_map(static fn (string $word): string => ucfirst($word), $words));
    }

    /** `resource-servers` is `resourceServers`; `user_id` is `userId`. */
    private static function camel(string $name): string
    {
        return lcfirst(self::pascal($name));
    }

    /** Refuses \$name when it is no PHP identifier, or one PHP, Psalm or the generated files keep. */
    private static function name(string $name, string $what): void
    {
        $kept = in_array(strtolower($name), self::RESERVED, true);
        if (preg_match('/^[A-Za-z_][A-Za-z0-9_]*$/D', $name) !== 1 || $kept) {
            throw new Refused(sprintf('%s would be named %s, which PHP or the generated code keeps.', $what, $name));
        }
    }

    // --- Values ---------------------------------------------------------------------------------------------------

    /**
     * ` (Users)`: the tag's `x-displayName`, when it has one.
     *
     * @param array<array-key, mixed> $tag
     */
    private static function display(array $tag): string
    {
        /** @var mixed $display */
        $display = $tag['x-displayName'] ?? null;

        return is_string($display) ? ' (' . $display . ')' : '';
    }

    /** `` `read:users` ``, for a docblock. */
    private static function code(string $text): string
    {
        return '`' . $text . '`';
    }

    /** `'image/png'`, a content type as a Psalm literal and a PHP string alike. */
    private static function literalType(string $type): string
    {
        return self::quote($type, 'content type');
    }

    private static function isJson(string $type): bool
    {
        return $type === 'application/json' || str_ends_with($type, '+json');
    }

    private static function phpString(string $value): string
    {
        return "'" . str_replace(['\\', "'"], ['\\\\', "\\'"], $value) . "'";
    }

    /**
     * @param array<string, true> $set
     * @return list<string>
     */
    private static function sorted(array $set): array
    {
        $names = array_map('strval', array_keys($set));
        sort($names, SORT_STRING);

        return $names;
    }

    /** @return array<array-key, mixed> */
    private static function map(mixed $value, string $where): array
    {
        if (!is_array($value)) {
            throw new Refused(sprintf('%s is not an object.', $where));
        }

        return $value;
    }

    /** @return list<mixed> */
    private static function list(mixed $value, string $where): array
    {
        if (!is_array($value) || !array_is_list($value)) {
            throw new Refused(sprintf('%s is not a list.', $where));
        }

        return $value;
    }

    private static function text(mixed $value, string $where): string
    {
        if (!is_string($value)) {
            throw new Refused(sprintf('%s is not a string.', $where));
        }

        return $value;
    }

    private static function show(mixed $value): string
    {
        return is_string($value) ? $value : get_debug_type($value);
    }
}
