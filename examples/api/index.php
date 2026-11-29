<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

// An API checking Clavia's access tokens on clavia-auth/clavia-php alone: no framework, PHP's built-in server,
// Guzzle as the PSR-18 client and Nyholm's PSR-7 and PSR-17. examples/api/README.md says what to set:
//
//     php -S 127.0.0.1:3001 examples/api/index.php

use Clavia\Sdk\Api\AccessToken;
use Clavia\Sdk\Api\Introspection;
use Clavia\Sdk\Api\ProtectedResourceMetadata;
use Clavia\Sdk\Api\RequireAccessToken;
use Clavia\Sdk\Api\Requirements;
use Clavia\Sdk\Api\Verifier;
use Clavia\Sdk\Discovery;
use Clavia\Sdk\Environment;
use Clavia\Sdk\InMemoryReplayCache;
use Clavia\Sdk\Issuer;
use Clavia\Sdk\Redis\RedisReplayCache;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use GuzzleHttp\Client;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7Server\ServerRequestCreator;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

require __DIR__ . '/../../vendor/autoload.php';

/** A setting examples/api/README.md lists, or null. */
$optional = static function (string $name): ?string {
    $value = getenv($name);

    return is_string($value) && $value !== '' ? $value : null;
};
/** A setting examples/api/README.md lists, or a refusal to start without it. */
$setting = static fn (string $name): string => $optional($name)
    ?? throw new RuntimeException($name . ' is not set: see examples/api/README.md.');

/** The step-up level the export route requires: Clavia's multi-factor `acr` (its `docs/design/mfa-policies.md`). */
$multiFactor = 'http://schemas.openid.net/pape/policies/2007/06/multi-factor';

$factory = new Psr17Factory();
$environment = $optional('CLAVIA_ENVIRONMENT') === 'development' ? Environment::Development : Environment::Production;

// Guzzle's sendRequest() follows no redirect, as the SDK requires. For the end-to-end tests, Clavia's names are
// reached at CLAVIA_EXAMPLE_CONNECT_TO (address:port), trusting the stack's own CA (CLAVIA_EXAMPLE_CA).
$options = ['timeout' => 10];
$connectTo = $optional('CLAVIA_EXAMPLE_CONNECT_TO');
if ($connectTo !== null) {
    $host = (string) parse_url($setting('CLAVIA_ISSUER'), PHP_URL_HOST);
    $options['verify'] = $setting('CLAVIA_EXAMPLE_CA');
    $options['curl'] = [CURLOPT_CONNECT_TO => [$host . ':443:' . $connectTo]];
}
$issuer = Issuer::fromUrl($setting('CLAVIA_ISSUER'), $environment);
$discovery = new Discovery($issuer, new Client($options), $factory, $factory);

// Each DPoP proof accepted once, by every process: Redis. PHP's built-in server runs this file afresh for each
// request, so without Redis a replayed proof is not seen.
$redisAddress = $optional('CLAVIA_EXAMPLE_REDIS');
if ($redisAddress !== null) {
    [$redisHost, $redisPort] = explode(':', $redisAddress, 2) + [1 => '6379'];
    $redis = new Redis();
    $redis->connect($redisHost, (int) $redisPort, 2.0);
    $replays = new RedisReplayCache($redis, 'clavia-example:' . $setting('CLAVIA_API_AUDIENCE') . ':');
} else {
    $replays = InMemoryReplayCache::forDevelopment();
}

$clientId = $optional('CLAVIA_API_CLIENT_ID');
$verifier = new Verifier(
    $discovery,
    // The API's identifier at Clavia: a token for another API is refused.
    audience: $setting('CLAVIA_API_AUDIENCE'),
    // Where callers reach this API: what a DPoP proof must name, whatever the request's Host says.
    url: $setting('CLAVIA_API_URL'),
    replayCache: $replays,
    // Opaque tokens (Clavia's default) are checked at the introspection endpoint, as this client.
    introspection: $clientId === null ? null : Introspection::asClient($clientId, $setting('CLAVIA_API_CLIENT_SECRET')),
);

/** What a route answers once its token is accepted: who it acts for and how it was checked, never the token. */
$whoAmI = new class ($factory) implements RequestHandlerInterface {
    public function __construct(private readonly Psr17Factory $factory)
    {
    }

    #[Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $token = $request->getAttribute(AccessToken::class);
        assert($token instanceof AccessToken);
        $body = json_encode([
            'sub' => $token->sub,
            'clientId' => $token->clientId,
            'scopes' => $token->scopes,
            'checkedBy' => $token->checkedBy->value,
            'bound' => $token->jkt !== null,
            'acr' => $token->acr,
        ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);

        return $this->factory->createResponse(StatusCodeInterface::STATUS_OK)
            ->withHeader('Content-Type', 'application/json')
            ->withBody($this->factory->createStream($body));
    }
};

// The routes: reading reports takes read:reports, writing them write:reports, and exporting them read:reports
// from a sign-in with a second factor (RFC 9470).
$routes = [
    RequestMethodInterface::METHOD_GET . ' /reports' => Requirements::scopes('read:reports'),
    RequestMethodInterface::METHOD_POST . ' /reports' => Requirements::scopes('write:reports'),
    RequestMethodInterface::METHOD_GET . ' /exports' => Requirements::scopes('read:reports')->withAcr($multiFactor),
];

$request = (new ServerRequestCreator($factory, $factory, $factory, $factory))->fromGlobals();
$path = $request->getUri()->getPath();
if ($path === (string) parse_url($verifier->metadataUrl(), PHP_URL_PATH)) {
    $response = (new ProtectedResourceMetadata($verifier, ['read:reports', 'write:reports'], $factory, $factory))
        ->handle($request);
} elseif (isset($routes[$request->getMethod() . ' ' . $path])) {
    $middleware = new RequireAccessToken($verifier, $routes[$request->getMethod() . ' ' . $path], $factory, $factory);
    $response = $middleware->process($request, $whoAmI);
} else {
    $response = $factory->createResponse(StatusCodeInterface::STATUS_NOT_FOUND);
}

foreach ($response->getHeaders() as $name => $values) {
    foreach ($values as $value) {
        header($name . ': ' . $value, false);
    }
}
// After the headers, never before: PHP sets 401 itself when a WWW-Authenticate header is sent, which would turn a
// 403 insufficient_scope into a 401.
http_response_code($response->getStatusCode());
echo $response->getBody();
