<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

// A server-rendered application signing people in with Clavia on clavia-auth/clavia-php alone: no framework, PHP's
// built-in server, sessions in Redis, Guzzle as the PSR-18 client and Nyholm's PSR-7 and PSR-17.
// examples/app/README.md says what to set:
//
//     php -S 127.0.0.1:3000 examples/app/index.php

use Clavia\Sdk\Application\Authentication;
use Clavia\Sdk\Application\CurrentSession;
use Clavia\Sdk\Application\RequireSession;
use Clavia\Sdk\Application\Routes;
use Clavia\Sdk\Application\Settings;
use Clavia\Sdk\Application\SignInRefused;
use Clavia\Sdk\Application\StepUpRequired;
use Clavia\Sdk\ClaviaError;
use Clavia\Sdk\Discovery;
use Clavia\Sdk\Environment;
use Clavia\Example\RedisCache;
use Clavia\Sdk\Redis\RedisAttemptStore;
use Clavia\Sdk\Redis\RedisReplayCache;
use Clavia\Sdk\Redis\RedisSessionStore;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use GuzzleHttp\Client;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7Server\ServerRequestCreator;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Psr\Log\AbstractLogger;

require __DIR__ . '/../../vendor/autoload.php';
require __DIR__ . '/InvalidCacheKey.php';
require __DIR__ . '/RedisCache.php';

/** A setting examples/app/README.md lists, or null. */
$optional = static function (string $name): ?string {
    $value = getenv($name);

    return is_string($value) && $value !== '' ? $value : null;
};
/** A setting examples/app/README.md lists, or a refusal to start without it. */
$setting = static fn (string $name): string => $optional($name)
    ?? throw new RuntimeException($name . ' is not set: see examples/app/README.md.');

/** Text for a page, escaped. */
$escape = static fn (string $text): string => htmlspecialchars($text, ENT_QUOTES | ENT_HTML5, 'UTF-8');

/** Each line to the server's own output: a message and its context, which the SDK keeps to kinds and codes. */
$logger = new class extends AbstractLogger {
    #[Override]
    public function log($level, string|Stringable $message, array $context = []): void
    {
        file_put_contents(
            'php://stderr',
            sprintf("[%s] %s %s\n", (string) $level, (string) $message, (string) json_encode($context)),
        );
    }
};

$factory = new Psr17Factory();
$environment = $optional('CLAVIA_ENVIRONMENT') === 'development' ? Environment::Development : Environment::Production;
$settings = Settings::fromEnvironment($environment);
$audience = $optional('CLAVIA_AUDIENCE');
if ($audience !== null) {
    $settings = $settings->withAudience($audience);
}
$scopes = $optional('CLAVIA_SCOPES');
if ($scopes !== null) {
    $settings = $settings->withScopes(explode(' ', $scopes));
}
// DPoP (RFC 9449), for a client registered with dpop_bound_access_tokens: each session's token bound to a key of its
// own, sent with a proof by send().
if ($optional('CLAVIA_DPOP') === '1') {
    $settings = $settings->withDpop();
}
// The algorithm the client is registered to have its ID tokens signed with: RS256 by default, as Clavia signs. ID
// tokens and back-channel logout tokens in any other are refused.
$algorithm = $optional('CLAVIA_ID_TOKEN_SIGNING_ALG');
if ($algorithm !== null) {
    $settings = $settings->withIdTokenSigningAlgorithm($algorithm);
}

// Guzzle's sendRequest() follows no redirect, as the SDK requires. For the end-to-end tests, Clavia's names are
// reached at CLAVIA_EXAMPLE_CONNECT_TO (address:port), trusting the stack's own CA (CLAVIA_EXAMPLE_CA).
$options = ['timeout' => 10];
$connectTo = $optional('CLAVIA_EXAMPLE_CONNECT_TO');
if ($connectTo !== null) {
    $host = (string) parse_url($settings->issuer->url, PHP_URL_HOST);
    $options['verify'] = $setting('CLAVIA_EXAMPLE_CA');
    $options['curl'] = [CURLOPT_CONNECT_TO => [$host . ':443:' . $connectTo]];
}
// Sessions, sign-in attempts, the logout tokens already seen and the issuer's document and keys, in the Redis every
// process of the application shares: PHP's built-in server runs this file afresh for each request, and a refresh is
// serialised across processes by the session store's lock.
[$redisHost, $redisPort] = explode(':', $setting('CLAVIA_EXAMPLE_REDIS'), 2) + [1 => '6379'];
$redis = new Redis();
$redis->connect($redisHost, (int) $redisPort, 2.0);

// The keys a sign-in read are held for the back-channel logout that follows in another process: the logout token is
// checked against them, without calling an issuer that may answer nothing else until it is answered.
$discovery = new Discovery(
    $settings->issuer,
    new Client($options),
    $factory,
    $factory,
    new RedisCache($redis),
    logger: $logger,
);

$authentication = new Authentication(
    $settings,
    $discovery,
    new RedisSessionStore($redis),
    new RedisAttemptStore($redis),
    // Back-channel logout: each logout token accepted once, across every process.
    new RedisReplayCache($redis),
    $factory,
    $factory,
);

/** A page of this application, never cached. */
$page = static fn (string $body, int $status = StatusCodeInterface::STATUS_OK): ResponseInterface => $factory
    ->createResponse($status)
    ->withHeader('Content-Type', 'text/html; charset=utf-8')
    ->withHeader('Cache-Control', 'no-store')
    ->withBody($factory->createStream(
        '<!doctype html><meta charset="utf-8"><title>Clavia example</title>' . $body,
    ));

/** `/`: who is signed in, with a sign-in link or a sign-out form. */
$home = static function (ServerRequestInterface $request) use ($authentication, $page, $escape): ResponseInterface {
    $session = $authentication->session($request);
    if ($session === null) {
        return $page('<p>Signed out.</p><p><a href="/auth/sign-in?return_to=/">Sign in</a></p>');
    }
    $person = $session->person;

    return $page(
        '<p id="person">Signed in as <strong>' . $escape($person->name ?? $person->email ?? $person->sub)
        . '</strong> (' . $escape($person->sub) . ').</p>'
        . '<form method="post" action="/auth/sign-out"><button type="submit">Sign out</button></form>',
    );
};

/**
 * `/token`: the session's access token, from `accessToken()`, refreshed first when it is due. The token stays on
 * the server: this answers a fingerprint of it, enough to tell two tokens apart (the end-to-end tests do).
 */
$token = static function (ServerRequestInterface $request) use ($authentication, $factory): ResponseInterface {
    $accessToken = $authentication->accessToken($request);
    $body = $accessToken === null
        ? ['signedIn' => false]
        : ['signedIn' => true, 'fingerprint' => substr(hash('sha256', $accessToken), 0, 16)];

    return $factory->createResponse(StatusCodeInterface::STATUS_OK)
        ->withHeader('Content-Type', 'application/json')
        ->withHeader('Cache-Control', 'no-store')
        ->withBody($factory->createStream(json_encode($body, JSON_THROW_ON_ERROR)));
};

/**
 * `/api`, behind {@see RequireSession}: calls CLAVIA_EXAMPLE_API on the server with the session's access token,
 * through `send()`: as `Bearer`, or as `DPoP` with a proof when DPoP is on, refreshed first when it is due. An API that
 * asks for a stronger sign-in (RFC 9470) sends the person to sign in again at that level, and back here.
 */
$apiUrl = $optional('CLAVIA_EXAMPLE_API');
$api = new class ($authentication, $factory, $page, $apiUrl) implements RequestHandlerInterface {
    /** @param Closure(string, int=): ResponseInterface $page */
    public function __construct(
        private readonly Authentication $authentication,
        private readonly Psr17Factory $factory,
        private readonly Closure $page,
        private readonly ?string $url,
    ) {
    }

    #[Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $session = $request->getAttribute(RequireSession::ATTRIBUTE);
        assert($session instanceof CurrentSession);
        if ($this->url === null) {
            return ($this->page)('<p>No API is set: CLAVIA_EXAMPLE_API.</p>', StatusCodeInterface::STATUS_NOT_FOUND);
        }
        try {
            $answer = $this->authentication->send(
                $request,
                $this->factory->createRequest(RequestMethodInterface::METHOD_GET, $this->url),
            );
        } catch (StepUpRequired $stepUp) {
            return $this->redirect($stepUp->signInPath('/api', $this->authentication->settings()->base));
        }
        if ($answer === null) {
            // The session ended in between: sign in again.
            return $this->redirect('/auth/sign-in?return_to=/api');
        }

        return ($this->page)('<p id="api">The API answered ' . $answer->getStatusCode() . '.</p>');
    }

    private function redirect(string $path): ResponseInterface
    {
        return $this->factory->createResponse(StatusCodeInterface::STATUS_SEE_OTHER)
            ->withHeader('Location', $this->authentication->settings()->appUrl . $path)
            ->withHeader('Cache-Control', 'no-store');
    }
};

$request = (new ServerRequestCreator($factory, $factory, $factory, $factory))->fromGlobals();
$path = $request->getUri()->getPath();
$get = $request->getMethod() === RequestMethodInterface::METHOD_GET;
try {
    $response = match (true) {
        // Everything under /auth/ is the SDK's: sign-in, the callback, sign-out and back-channel logout.
        str_starts_with($path, $settings->base . '/') => (new Routes($authentication))->handle($request),
        $get && $path === '/' => $home($request),
        $get && $path === '/token' => $token($request),
        $get && $path === '/api' => (new RequireSession($authentication, $factory))->process($request, $api),
        default => $page('<p>Not found.</p>', StatusCodeInterface::STATUS_NOT_FOUND),
    };
} catch (SignInRefused $refused) {
    // The issuer failed a refresh: the session is kept, and the person can try again. Its kind and code only.
    $logger->warning('A request failed: {kind}.', ['kind' => $refused->kind()->value, 'code' => $refused->errorCode]);
    $response = $page('<p>Clavia could not be reached. Try again.</p>', $refused->status());
} catch (ClaviaError | RuntimeException | ClientExceptionInterface $error) {
    // Never the message: it is the class alone that is logged.
    $logger->error('A request failed: {class}.', ['class' => $error::class]);
    $response = $page('<p>Something went wrong.</p>', StatusCodeInterface::STATUS_INTERNAL_SERVER_ERROR);
}

foreach ($response->getHeaders() as $name => $values) {
    foreach ($values as $value) {
        // Each Set-Cookie on its own line: false keeps the ones before.
        header($name . ': ' . $value, false);
    }
}
// After the headers, never before: PHP sets 302 itself when a Location header is sent, which would turn a 303 into
// a 302.
http_response_code($response->getStatusCode());
echo $response->getBody();
