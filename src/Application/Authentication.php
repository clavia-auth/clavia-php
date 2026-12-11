<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Application;

use Clavia\Sdk\ClientAuthentication;
use Clavia\Sdk\Discovery;
use Clavia\Sdk\DiscoveryDocument;
use Clavia\Sdk\ErrorKind;
use Clavia\Sdk\Internal\Base64Url;
use Clavia\Sdk\Internal\Challenges;
use Clavia\Sdk\Internal\DpopCall;
use Clavia\Sdk\Internal\DpopNonces;
use Clavia\Sdk\Internal\IssuerHttp;
use Clavia\Sdk\Internal\Jws;
use Clavia\Sdk\Internal\Sealing;
use Clavia\Sdk\IssuerProblem;
use Clavia\Sdk\IssuerUnavailable;
use Clavia\Sdk\ReplayCache;
use Closure;
use Fig\Http\Message\StatusCodeInterface;
use InvalidArgumentException;
use JsonException;
use LogicException;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Log\LogLevel;
use RuntimeException;
use SensitiveParameter;

use function array_is_list;
use function abs;
use function array_key_exists;
use function base64_encode;
use function count;
use function explode;
use function hash;
use function hash_equals;
use function http_build_query;
use function implode;
use function in_array;
use function is_array;
use function is_int;
use function is_string;
use function json_decode;
use function json_encode;
use function max;
use function min;
use function preg_match;
use function random_bytes;
use function sort;
use function str_contains;
use function strtolower;
use function trim;
use function urldecode;
use function urlencode;

use const JSON_THROW_ON_ERROR;
use const PHP_QUERY_RFC3986;

/**
 * Sign-in for a server-rendered application, as a backend for frontend (clavia's `docs/design/sdks.md` §5.1): the
 * authorization code flow with PKCE, a pushed authorization request whenever the issuer offers one, the ID token
 * checked, the person read from userinfo, and a session kept on the server behind a 256-bit handle in one cookie.
 * The tokens never reach the browser.
 *
 * - {@see Authentication::beginSignIn()} serves `GET {base}/sign-in?return_to=/path`: it sends the browser to the
 *   issuer (`303`). A `return_to` that is not a local path is refused (`400`); without one, the person lands on `/`.
 * - {@see Authentication::completeSignIn()} serves `GET {base}/callback`: it makes the session and sends the
 *   browser to its `return_to` (`303`), or answers the sign-in-failed page.
 *
 * Once signed in (§5.2):
 *
 * - {@see Authentication::session()} tells who is signed in on a request, or null: the person, the scopes and the
 *   application's `data`, never a token. A session ends past its absolute lifetime however active, and after its
 *   idle lifetime unused; when it was last seen is written back at most once a minute.
 * - {@see Authentication::accessToken()} hands out the session's access token, to call an API with, refreshed first
 *   when it expires within a minute. The refresh runs under the session's lock ({@see SessionStore::exclusively()})
 *   from the session read again, and only if it is still due: however many requests ask at once, in however many
 *   processes, the refresh token is presented once (§7), and those that waited take the new tokens. The handle,
 *   and so the cookie, never changes.
 * - {@see Authentication::idToken()} hands out the session's ID token, as the issuer returned it at sign-in or at the
 *   last refresh that sent one: the proof of the sign-in to this client, to pass as `id_token_hint` or to show the
 *   person their own session. It refreshes nothing, and is never a credential for an API.
 * - {@see Authentication::send()} calls an API with it, as `@clavia-auth/core`'s `clavia.fetch()` does: the token
 *   attached as `Bearer`, or with `dpop` on as `DPoP` with a proof by the session's key (RFC 9449 §7); a step-up the
 *   API asks for raised as {@see StepUpRequired}.
 * - {@see RequireSession} is the PSR-15 middleware for the pages that need a person.
 *
 * And to sign out (§5.3), {@see Authentication::signOut()} serves `POST {base}/sign-out`, from a form of the
 * application's own pages: the session ends here, its refresh token is given back, and the browser goes to the
 * issuer to end its session there too. There is no `GET` sign-out: an image tag on any site could fire one.
 *
 * Sessions also end from the issuer (§5.4, §5.5):
 *
 * - {@see Authentication::backChannelLogout()} serves `POST {base}/backchannel-logout`, where the issuer posts a
 *   logout token whenever a session ends there (an operator, a deactivation, a SCIM deprovisioning): every session
 *   of its `sid` ends here too, or of its `sub` when it names no `sid`. Register `{appUrl}{base}/backchannel-logout`
 *   as the client's back-channel logout URI.
 * - A step-up: an API that asks for a stronger sign-in answers with a challenge {@see StepUpRequired::fromResponse()}
 *   reads; its {@see StepUpRequired::signInPath()} starts a sign-in with `acr_values` and `max_age`, and the session
 *   it makes replaces the one the browser had.
 *
 * {@see Routes} serves them under `base`. Two hooks shape a sign-in:
 *
 * - `onSignedIn(Person $person, array $claims)`, called once a person has signed in and before the session is made,
 *   with the ID token's claims: it returns `['data' => …]` to keep as the session's `data` (at most 4 KiB of JSON),
 *   `null` to keep none, or `false` to refuse the sign-in (`access_denied`).
 * - `signInFailed(SignInRefused $refused, ServerRequestInterface $request)` returns the page a refused sign-in
 *   answers with. By default, "Sign-in failed." and the refusal's status, nothing more: the issuer's words never
 *   reach a page.
 *
 * Every refusal is logged to the discovery's logger by reason and `error` code, never with a token, a code, a
 * secret or the issuer's description.
 *
 * Example:
 *
 * ```php
 * $factory = new Psr17Factory();
 * $settings = Settings::fromEnvironment();
 * $discovery = new Discovery($settings->issuer, $client, $factory, $factory, $cache, logger: $logger);
 * $authentication = new Authentication(
 *     $settings,
 *     $discovery,
 *     new RedisSessionStore($redis),
 *     new RedisAttemptStore($redis),
 *     new RedisReplayCache($redis),
 *     $factory,
 *     $factory,
 *     onSignedIn: static fn (Person $person, array $claims): ?array => $person->emailVerified === true
 *         ? ['data' => ['plan' => 'pro']]
 *         : null,
 * );
 * $routes = new Routes($authentication);   // a PSR-15 handler, mounted on /auth/*
 *
 * $session = $authentication->session($request);       // a CurrentSession, or null: send the person to sign in
 * $token = $authentication->accessToken($request);     // a string, or null; SignInRefused when the issuer fails
 * $idToken = $authentication->idToken($request);       // a string, or null; never refreshed, never for an API
 * $answer = $authentication->send($request, $factory->createRequest('GET', 'https://reports.example.com/api'));
 * ```
 *
 * ```html
 * <form method="post" action="/auth/sign-out"><button>Sign out</button></form>
 * ```
 */
final class Authentication
{
    /** How long a sign-in may take between the redirect and the callback, in seconds. */
    public const int ATTEMPT_LIFETIME = 600;

    /** The clock skew an ID token's `exp`, `iat` and `nbf` are allowed, in seconds. */
    public const int LEEWAY = 30;

    /** An access token this close to its expiry is refreshed before it is handed out, in seconds. */
    public const int REFRESH_AHEAD = 60;

    /** How often, at most, when a session was last seen is written back, in seconds. */
    public const int TOUCH_INTERVAL = 60;

    /** How far a logout token's `iat` may be from now, either way, in seconds (§7). */
    public const int LOGOUT_TOKEN_WINDOW = 300;

    /** The event a logout token carries (OpenID Connect Back-Channel Logout 1.0 §2.4). */
    public const string BACK_CHANNEL_LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout';

    private const string AUTHORIZATION = 'authorization_endpoint';
    private const string PUSHED = 'pushed_authorization_request_endpoint';
    private const string TOKEN = 'token_endpoint';
    private const string USERINFO = 'userinfo_endpoint';
    private const string REVOCATION = 'revocation_endpoint';
    private const string END_SESSION = 'end_session_endpoint';

    /** The parameters of an authorization response that may appear once only (RFC 6749 §3.1). */
    private const array SINGLE = ['iss', 'state', 'code', 'error'];

    private readonly IssuerHttp $http;

    /** The DPoP nonces the issuer and the APIs asked for, by origin (RFC 9449 §8, §9). */
    private readonly DpopNonces $nonces;

    /** @var (Closure(Person, array<string, mixed>): mixed)|null */
    private readonly ?Closure $onSignedIn;

    /** @var (Closure(SignInRefused, ServerRequestInterface): ResponseInterface)|null */
    private readonly ?Closure $signInFailed;

    /**
     * @param (callable(Person, array<string, mixed>): (array{data: mixed}|false|null))|null $onSignedIn
     * @param (callable(SignInRefused, ServerRequestInterface): ResponseInterface)|null $signInFailed
     * @throws InvalidArgumentException when \$discovery is not for the issuer of \$settings
     */
    public function __construct(
        private readonly Settings $settings,
        private readonly Discovery $discovery,
        private readonly SessionStore $sessions,
        private readonly AttemptStore $attempts,
        private readonly ReplayCache $replays,
        private readonly ResponseFactoryInterface $responses,
        private readonly StreamFactoryInterface $streams,
        ?callable $onSignedIn = null,
        ?callable $signInFailed = null,
    ) {
        $issuer = $discovery->issuer();
        if ($issuer->url !== $settings->issuer->url || $issuer->environment !== $settings->issuer->environment) {
            throw new InvalidArgumentException('The discovery is for another issuer than the settings name.');
        }
        $this->http = $discovery->http();
        $this->nonces = new DpopNonces();
        $this->onSignedIn = $onSignedIn === null ? null : Closure::fromCallable($onSignedIn);
        $this->signInFailed = $signInFailed === null ? null : Closure::fromCallable($signInFailed);
    }

    public function settings(): Settings
    {
        return $this->settings;
    }

    /**
     * `GET {base}/sign-in?return_to=/path`: a state, a nonce and a PKCE verifier are made, the attempt is kept for
     * ten minutes and the browser bound to it by `__Host-clavia_tx`, and it is sent (`303`) to the authorization
     * endpoint, with `client_id` and `request_uri` alone when the request was pushed (RFC 9126).
     *
     * A step-up adds `acr_values` and `max_age` ({@see StepUpRequired::signInPath()}, RFC 9470 §4). `acr_values` is
     * sent only when discovery's `acr_values_supported` lists every value, and dropped otherwise (§5.1, step 1).
     * `max_age` is OpenID Connect Core's own (§3.1.2.1), which every provider takes and no metadata advertises: it is
     * sent as asked, a number of seconds, and the ID token's `auth_time` must then be that recent. Another `max_age`
     * is refused (`400`).
     */
    public function beginSignIn(ServerRequestInterface $request): ResponseInterface
    {
        $query = self::query($request);
        $path = $query['return_to'][0] ?? null;
        try {
            $returnTo = $path === null ? ReturnTo::root() : ReturnTo::fromPath($path);
        } catch (InvalidArgumentException) {
            return $this->page(StatusCodeInterface::STATUS_BAD_REQUEST, 'return_to is not a local path.');
        }
        $maxAge = $query['max_age'][0] ?? null;
        if ($maxAge !== null && preg_match('/^\d{1,9}$/D', $maxAge) !== 1) {
            return $this->page(StatusCodeInterface::STATUS_BAD_REQUEST, 'max_age is a number of seconds.');
        }

        try {
            $attempt = SignInAttempt::begin(
                self::random(),
                self::random(),
                self::random(),
                $returnTo,
                $this->advertised($query['acr_values'][0] ?? null),
                $maxAge === null ? null : (int) $maxAge,
                // With DPoP, the session's key is made now: the pushed request and the code are bound to it.
                $this->settings->dpop ? DpopKey::generate() : null,
            );
            $location = $this->authorizationUrl($attempt);
            $this->attempts->put(
                Sealing::sealAttempt($this->settings->sessionKeys, $attempt),
                $attempt->state,
                self::ATTEMPT_LIFETIME,
            );
        } catch (SignInRefused $refused) {
            return $this->failed($refused, $request, []);
        }

        return $this->redirect($location, [
            $this->cookie($this->attemptCookie(), $attempt->state, self::ATTEMPT_LIFETIME),
        ]);
    }

    /**
     * `GET {base}/callback`: the attempt is claimed by the browser that started it, the code redeemed, the ID token
     * and userinfo checked, the session made behind a new handle in `__Host-clavia_session`, and the browser sent
     * (`303`) to its return path. A refusal answers the sign-in-failed page. The attempt cookie goes, whatever
     * happens.
     *
     * The session the browser had, if any, ends once the new one is made: a step-up, or a second sign-in, replaces
     * it (§5.5).
     */
    public function completeSignIn(ServerRequestInterface $request): ResponseInterface
    {
        $clear = $this->cookie($this->attemptCookie(), '', 0);
        $lifetime = $this->settings->absoluteLifetime;
        try {
            $query = self::query($request);
            $attempt = $this->claim($request, $query);
            [$tokens, $claims, $person] = $this->redeem($query, $attempt);
            /** @var mixed $data */
            $data = $this->decide($person, $claims);

            /** @var mixed $sid */
            $sid = $claims['sid'] ?? null;
            $sid = is_string($sid) ? $sid : null;
            $session = Session::start($person, $sid, $tokens, $this->http->now(), $lifetime, $data);
            // A new handle at every sign-in, never one the browser brought (§7, _A session is fixed by nobody_).
            $handle = Handle::new();
            $key = $handle->digest();
            // Kept for its idle lifetime; each use pushes that further, never past the absolute end.
            $this->sessions->create(
                $key,
                Sealing::sealSession($this->settings->sessionKeys, $key, $session),
                $this->settings->idleLifetime,
                SessionIndex::of($session->sid, $person->sub),
            );
            // A step-up, or a second sign-in: the new session replaces the one this browser had (§5.5).
            $previous = Handle::fromCookie($this->readCookie($request, $this->sessionCookie()));
            if ($previous !== null) {
                $this->sessions->destroy($previous->digest());
            }
        } catch (SignInRefused $refused) {
            return $this->failed($refused, $request, [$clear]);
        }

        return $this->redirect($this->settings->appUrl . $attempt->returnTo->path, [
            $clear,
            $this->cookie($this->sessionCookie(), $handle->value, $lifetime),
        ]);
    }

    /**
     * Who is signed in on \$request, from its session cookie, or null: no cookie, a cookie that is not a handle (the
     * store is not asked), a record that does not open, a session ended, past its absolute lifetime, or unused for
     * longer than its idle lifetime (it is then ended here). Never a token.
     *
     * @throws RuntimeException when the session store cannot answer
     */
    public function session(ServerRequestInterface $request): ?CurrentSession
    {
        $found = $this->find($request);

        return $found === null ? null : CurrentSession::of($found[1]);
    }

    /**
     * The access token of the session on \$request, to call the API it is for, refreshed first when it expires within
     * a minute (RFC 6749 §6). Server-side only: never send it to the browser.
     *
     * Null when there is no session (as {@see Authentication::session()}), when the session has no refresh token and
     * its access token is due, or when the issuer refuses the refresh token (`invalid_grant`: spent, revoked or
     * expired): the session then ends, and the person signs in again.
     *
     * @throws SignInRefused `provider_error` or `unreachable` when the refresh fails otherwise; the session is kept,
     *         since its refresh token was not spent
     * @throws RuntimeException when the session store cannot answer
     */
    public function accessToken(ServerRequestInterface $request): ?string
    {
        return $this->tokens($request)?->accessToken;
    }

    /**
     * The ID token of the session on \$request, compact, as the issuer returned it at sign-in or at the last refresh
     * that sent one (checked then, OpenID Connect Core §3.1.3.7 and §12.2), or null when there is no session (as
     * {@see Authentication::session()}, which this reads the session as). Server-side only: never send it to the
     * browser.
     *
     * It proves the sign-in to this client: its `aud` is the client, not an API. Pass it as `id_token_hint`, or read
     * it to show the person their own session; never send it to an API as a credential: {@see Authentication::send()}
     * attaches the access token only, and an API that checks its tokens refuses an ID token.
     *
     * It takes no lock and refreshes nothing: the token may be past its `exp`, and still records the sign-in (OpenID
     * Connect Core §2).
     *
     * Example:
     *
     * ```php
     * $idToken = $authentication->idToken($request);   // ?string
     * if ($idToken !== null) {
     *     $location = 'https://other.example.com/logout?' . http_build_query(['id_token_hint' => $idToken]);
     * }
     * ```
     *
     * @throws RuntimeException when the session store cannot answer
     */
    public function idToken(ServerRequestInterface $request): ?string
    {
        $found = $this->find($request);

        return $found === null ? null : $found[1]->tokens->idToken;
    }

    /**
     * \$call sent to an API with the access token of the session on \$request, through the SDK's PSR-18 client: the
     * PSR-18 counterpart of `@clavia-auth/core`'s `clavia.fetch()`. The token is the one
     * {@see Authentication::accessToken()} hands out, refreshed first when due, under the session's lock.
     *
     * It goes as `Authorization: Bearer …`; or, for a session whose token is bound to its DPoP key (`dpop` on), as
     * `Authorization: DPoP …` with a `DPoP` proof by that key naming \$call's method and URL (without its query and
     * fragment), the token's hash (`ath`), a fresh `jti` and `iat` now (RFC 9449 §7.1). A bound token is never sent
     * as `Bearer`. When the API asks for a nonce (`401`, `DPoP error="use_dpop_nonce"`, and a `DPoP-Nonce`), the call
     * is sent once more with it in a new proof, never a third time (§9); the nonce is kept for that origin's next
     * calls.
     *
     * The API's answer comes back as it is, a refusal included, but for a step-up: a `401` asking for a stronger
     * sign-in (`insufficient_user_authentication`, RFC 9470 §3) is thrown as {@see StepUpRequired}. Null when there is
     * no session, as `clavia.fetch()` resolves `null`: nothing is sent, and the person signs in.
     *
     * Example:
     *
     * ```php
     * try {
     *     $answer = $authentication->send($request, $factory->createRequest('GET', 'https://reports.example.com/api'));
     *     if ($answer === null) {
     *         return $factory->createResponse(StatusCodeInterface::STATUS_SEE_OTHER)
     *             ->withHeader('Location', '/auth/sign-in?return_to=/reports');
     *     }
     * } catch (StepUpRequired $stepUp) {
     *     return $factory->createResponse(StatusCodeInterface::STATUS_SEE_OTHER)
     *         ->withHeader('Location', $stepUp->signInPath('/reports'));
     * }
     * ```
     *
     * @throws StepUpRequired when the API asks for a stronger sign-in
     * @throws SignInRefused `provider_error` or `unreachable` when a refresh fails, as accessToken() throws it
     * @throws ClientExceptionInterface when the API cannot be reached
     * @throws RuntimeException when the session store cannot answer
     */
    public function send(ServerRequestInterface $request, RequestInterface $call): ?ResponseInterface
    {
        $tokens = $this->tokens($request);
        if ($tokens === null) {
            return null;
        }
        $key = $tokens->dpopKey;
        if ($key === null) {
            $answer = $this->http->sendToApi($call->withHeader('Authorization', 'Bearer ' . $tokens->accessToken));
        } else {
            $answer = $this->sendWithProof($call, $key, $tokens->accessToken);
        }
        $stepUp = StepUpRequired::fromResponse($answer);
        if ($stepUp !== null) {
            throw $stepUp;
        }

        return $answer;
    }

    /**
     * The session's token, refreshed first when it is due, under the session's lock (§2, _Refresh_); null as
     * {@see Authentication::accessToken()} says.
     *
     * @throws SignInRefused
     * @throws RuntimeException
     */
    private function tokens(ServerRequestInterface $request): ?TokenSet
    {
        $found = $this->find($request);
        if ($found === null) {
            return null;
        }
        [$key, $session] = $found;
        if (!$this->due($session)) {
            return $session->tokens;
        }

        // Under the session's lock, across processes: read again, and refresh only if it is still due, so the
        // requests that waited take the new tokens instead of presenting the spent refresh token (§2, Refresh).
        return $this->sessions->exclusively($key, function () use ($key): ?TokenSet {
            $current = $this->open($key);
            if ($current === null) {
                return null;
            }
            if (!$this->due($current)) {
                return $current->tokens;
            }
            if ($current->tokens->refreshToken === null) {
                $this->sessions->destroy($key);

                return null;
            }
            try {
                $tokens = $this->refresh($key, $current, $current->tokens->refreshToken);
            } catch (SignInRefused $refused) {
                $this->http->logger()->warning('A refresh was refused: {reason}.', [
                    'kind' => $refused->kind()->value,
                    'reason' => $refused->reason->value,
                    'code' => $refused->errorCode,
                ]);

                throw $refused;
            }
            if ($tokens === null) {
                return null;
            }
            $this->save($key, $current->withTokens($tokens)->seenAt($this->http->now()));

            return $tokens;
        });
    }

    /**
     * \$call with `Authorization: DPoP` and a proof by \$key naming \$accessToken, sent once more with the API's nonce
     * when it asks for one (RFC 9449 §9). The proof's `htu` is \$call's own URL: never one built from a header.
     *
     * @throws ClientExceptionInterface
     */
    private function sendWithProof(
        RequestInterface $call,
        DpopKey $key,
        #[SensitiveParameter] string $accessToken,
    ): ResponseInterface {
        // RFC 9449 §4.2: the target URI without query and fragment, and never with credentials in it.
        $url = (string) $call->getUri()->withUserInfo('')->withQuery('')->withFragment('');
        $body = $call->getBody();
        if (!$body->isSeekable()) {
            // Read once: a retry sends it again.
            $call = $call->withBody($this->streams->createStream($body->getContents()));
        }
        $call = $call->withHeader('Authorization', 'DPoP ' . $accessToken);
        $answer = $this->http->sendToApi($call->withHeader('DPoP', $this->proof($call, $url, $key, $accessToken)));
        if ($this->nonces->remember($url, $answer) && Challenges::asksForDpopNonce($answer)) {
            $call->getBody()->rewind();
            $answer = $this->http->sendToApi(
                $call->withHeader('DPoP', $this->proof($call, $url, $key, $accessToken)),
            );
            $this->nonces->remember($url, $answer);
        }

        return $answer;
    }

    private function proof(
        RequestInterface $call,
        string $url,
        DpopKey $key,
        #[SensitiveParameter] string $accessToken,
    ): string {
        return $key->proof($call->getMethod(), $url, $this->http->now(), $accessToken, $this->nonces->for($url));
    }

    /**
     * `POST {base}/sign-out` (§5.3, §7 _A session is fixed by nobody_). A request whose `Origin` is not `appUrl`'s
     * is refused (`403`) and changes nothing: browsers send `Origin` on every `POST`, so one without it, or with
     * `null`, is not the application's own form, and a sign-out another site could fire would sign anyone out.
     *
     * Otherwise the session is ended first, so it is gone whatever happens next; then its refresh token is revoked
     * (RFC 7009), best effort: a failure is logged by endpoint, problem and status and the sign-out goes on, since
     * the token dies with its family anyway. The browser is sent (`303`) to the issuer's end-session endpoint with
     * `id_token_hint`, `client_id`, `post_logout_redirect_uri` ({@see Settings::signedOutUrl()}) and a `state`
     * (OpenID Connect RP-Initiated Logout 1.0 §2); to `signedOutPath` itself when there was no session or the issuer
     * names no such endpoint. The session cookie is cleared on every sign-out.
     *
     * Example:
     *
     * ```php
     * $response = $authentication->signOut($request);   // 303, or 403 from another origin
     * ```
     *
     * @throws RuntimeException when the session store cannot answer
     */
    public function signOut(ServerRequestInterface $request): ResponseInterface
    {
        if ($request->getHeaderLine('Origin') !== $this->settings->appUrl) {
            return $this->page(StatusCodeInterface::STATUS_FORBIDDEN, 'Forbidden.');
        }

        $clear = $this->cookie($this->sessionCookie(), '', 0);
        $signedOut = $this->settings->signedOutUrl();
        $handle = Handle::fromCookie($this->readCookie($request, $this->sessionCookie()));
        if ($handle === null) {
            return $this->redirect($signedOut, [$clear]);
        }
        $key = $handle->digest();
        // Ended first: whatever happens next, the session is gone here.
        $sealed = $this->sessions->destroy($key);
        $session = $sealed === null ? null : Sealing::openSession($this->settings->sessionKeys, $key, $sealed);
        if ($session === null) {
            return $this->redirect($signedOut, [$clear]);
        }

        $document = $this->documentOrNull();
        if ($session->tokens->refreshToken !== null && $document !== null) {
            $this->revoke($document, $session->tokens->refreshToken);
        }
        $endSession = $document?->endpoint(self::END_SESSION);
        if ($endSession === null) {
            return $this->redirect($signedOut, [$clear]);
        }

        return $this->redirect(self::withQuery($endSession, [
            'id_token_hint' => $session->tokens->idToken,
            'client_id' => $this->settings->clientId,
            'post_logout_redirect_uri' => $signedOut,
            'state' => self::random(),
        ]), [$clear]);
    }

    /**
     * `POST {base}/backchannel-logout` (OpenID Connect Back-Channel Logout 1.0, §5.4): the issuer posts a logout
     * token, `application/x-www-form-urlencoded`, as one `logout_token`. The token is checked as Back-Channel Logout
     * §2.6 says (§7): `typ` `logout+jwt` when it has one; signed by the issuer's key named by `kid` (or its only key
     * for the token's algorithm, when the token names none), in the client's registered algorithm, which must be that
     * key's own; `iss` the issuer; `aud` this client; `iat` within five minutes of now, either way, and `exp`, when it
     * has one, to come; the back-channel logout event; a `sid` or a `sub`; no `nonce`; and a `jti`, claimed once in the
     * {@see ReplayCache} after every other check, so a forged token spends nothing.
     *
     * Then every session of its `sid` ends, or of its `sub` when it names no `sid`, and the answer is `200`. A token
     * refused, or a request built wrong, ends nothing and answers `400` with `{"error":"invalid_request"}`; both are
     * never cached (§2.8). A refusal is logged by its reason, never with the token.
     *
     * Example:
     *
     * ```php
     * $response = $authentication->backChannelLogout($request);   // 200, or 400 for a token refused
     * ```
     *
     * @throws RuntimeException when the session store or the replay cache cannot answer: nothing is accepted then
     */
    public function backChannelLogout(ServerRequestInterface $request): ResponseInterface
    {
        $type = strtolower(trim(explode(';', $request->getHeaderLine('Content-Type'))[0]));
        $body = $request->getBody();
        if ($body->isSeekable()) {
            $body->rewind();
        }
        $tokens = $type === 'application/x-www-form-urlencoded'
            ? self::form($body->getContents())['logout_token'] ?? []
            : [];
        if (count($tokens) !== 1 || $tokens[0] === '') {
            return $this->logoutRefused('request');
        }

        $target = $this->logoutTarget($tokens[0]);
        if (is_string($target)) {
            return $this->logoutRefused($target);
        }
        [$by, $value] = $target;
        $ended = $by === 'sid' ? $this->sessions->destroyBySid($value) : $this->sessions->destroyBySubject($value);
        $this->http->logger()->info('A back-channel logout ended {count} session(s).', ['count' => $ended]);

        return $this->responses->createResponse(StatusCodeInterface::STATUS_OK)
            ->withHeader('Cache-Control', 'no-store');
    }

    /**
     * A plain-text page, never cached.
     *
     * @internal
     * @psalm-internal Clavia\Sdk
     * @param array<string, string> $headers
     */
    public function page(int $status, string $text, array $headers = []): ResponseInterface
    {
        $response = $this->responses->createResponse($status)
            ->withHeader('Content-Type', 'text/plain; charset=utf-8')
            ->withHeader('Cache-Control', 'no-store')
            ->withBody($this->streams->createStream($text));
        foreach ($headers as $name => $value) {
            $response = $response->withHeader($name, $value);
        }

        return $response;
    }

    /** `__Host-clavia_tx`, or `clavia_tx` over plain http to this machine. */
    public function attemptCookie(): string
    {
        return $this->settings->secureCookies() ? '__Host-clavia_tx' : 'clavia_tx';
    }

    /** `__Host-clavia_session`, or `clavia_session` over plain http to this machine. */
    public function sessionCookie(): string
    {
        return $this->settings->secureCookies() ? '__Host-clavia_session' : 'clavia_session';
    }

    /**
     * The session the request's cookie names, and its key, if it is still on. When it was last seen is written back
     * at most once a minute, under the lock, from the record read again: a write from a stale read could put back a
     * refresh token another request has just spent.
     *
     * @return array{string, Session}|null
     */
    private function find(ServerRequestInterface $request): ?array
    {
        $handle = Handle::fromCookie($this->readCookie($request, $this->sessionCookie()));
        if ($handle === null) {
            return null;
        }
        $key = $handle->digest();
        $session = $this->open($key);
        if ($session === null) {
            return null;
        }
        if ($this->http->now() - $session->lastSeenAt < self::TOUCH_INTERVAL) {
            return [$key, $session];
        }

        $touched = $this->sessions->exclusively($key, function () use ($key): ?Session {
            $current = $this->open($key);
            if ($current === null) {
                return null;
            }
            $now = $this->http->now();
            if ($now - $current->lastSeenAt < self::TOUCH_INTERVAL) {
                return $current;
            }
            $seen = $current->seenAt($now);
            $this->save($key, $seen);

            return $seen;
        });

        return $touched === null ? null : [$key, $touched];
    }

    /** The session under \$key, opened, or null: one past its end, or unused too long, is ended here. */
    private function open(string $key): ?Session
    {
        $sealed = $this->sessions->read($key);
        $session = $sealed === null ? null : Sealing::openSession($this->settings->sessionKeys, $key, $sealed);
        if ($session === null) {
            return null;
        }
        $now = $this->http->now();
        if ($now >= $session->expiresAt || $now - $session->lastSeenAt >= $this->settings->idleLifetime) {
            $this->sessions->destroy($key);

            return null;
        }

        return $session;
    }

    /** Kept for its idle lifetime, never past its absolute end; a session ended meanwhile stays ended. */
    private function save(string $key, Session $session): void
    {
        $ttl = max(1, min($this->settings->idleLifetime, $session->expiresAt - $this->http->now()));
        $this->sessions->save($key, Sealing::sealSession($this->settings->sessionKeys, $key, $session), $ttl);
    }

    private function due(Session $session): bool
    {
        return $this->http->now() >= $session->tokens->accessTokenExpiresAt - self::REFRESH_AHEAD;
    }

    /**
     * New tokens for \$session by its refresh token (RFC 6749 §6), or null once the session under \$key is ended: the
     * issuer refused the refresh token (`invalid_grant`), or sent an ID token that fails its checks. What the issuer
     * does not send again is kept: the refresh token when it does not rotate it, the ID token, the scopes.
     *
     * A new ID token is checked as at sign-in, `nonce` aside, then against the one it replaces (OpenID Connect Core
     * §12.2, clavia's `docs/design/sdks.md` §5.2). One that fails ends the session: the refresh token was spent, so it
     * cannot go on with the old tokens, and an issuer that names another person at a refresh is not one to go on with
     * at all. The refresh token it sent is revoked, best effort, as at sign-out.
     *
     * @throws SignInRefused on any other failure: the refresh token was not spent
     */
    private function refresh(string $key, Session $session, #[SensitiveParameter] string $refreshToken): ?TokenSet
    {
        $document = $this->document();
        $tokenEndpoint = $document->endpoint(self::TOKEN) ?? throw self::providerError();
        [$form, $headers] = $this->authenticated([
            'grant_type' => 'refresh_token',
            'refresh_token' => $refreshToken,
        ], false);
        // With DPoP, a proof by the session's key: the new access token is bound to it (RFC 9449 §5).
        $dpopKey = $session->tokens->dpopKey;
        try {
            [$answer] = $this->call(fn (): array => $this->http->postForm(
                self::TOKEN,
                $tokenEndpoint,
                $form,
                $headers,
                StatusCodeInterface::STATUS_OK,
                $this->dpop($dpopKey),
            ));
        } catch (SignInRefused $refused) {
            if ($refused->errorCode === 'invalid_grant') {
                $this->sessions->destroy($key);
                $this->http->logger()->info('A session ended: the issuer refused its refresh token.', [
                    'kind' => ErrorKind::SignInRefused->value,
                    'code' => 'invalid_grant',
                ]);

                return null;
            }

            throw $refused;
        }

        $accessToken = $answer['access_token'] ?? null;
        $tokenType = $answer['token_type'] ?? null;
        $expiresIn = $answer['expires_in'] ?? 0;
        /** @var mixed $refresh */
        $refresh = $answer['refresh_token'] ?? null;
        $rotated = is_string($refresh) && $refresh !== '' ? $refresh : null;
        $scope = $answer['scope'] ?? null;
        /** @var mixed $id */
        $id = $answer['id_token'] ?? null;
        $idToken = is_string($id) && $id !== '' ? $id : null;
        if (
            !is_string($accessToken)
            || $accessToken === ''
            || !is_string($tokenType)
            || strtolower($tokenType) !== self::tokenType($dpopKey)
            || !is_int($expiresIn)
            || $expiresIn < 0
            || ($refresh !== null && $rotated === null)
            || ($scope !== null && !is_string($scope))
            || ($id !== null && $idToken === null)
        ) {
            throw self::providerError();
        }
        $failed = $idToken === null
            ? null
            : $this->refreshedIdTokenFails($idToken, $session->tokens->idToken, $document);
        if ($failed !== null) {
            // Ended first: whatever happens next, the session is gone here.
            $this->sessions->destroy($key);
            $this->http->logger()->warning(
                'A session ended: the ID token a refresh returned failed its {check} check.',
                ['kind' => ErrorKind::SignInRefused->value, 'reason' => $failed[0]->value, 'check' => $failed[1]],
            );
            $this->revoke($document, $rotated ?? $refreshToken);

            return null;
        }

        return TokenSet::issued(
            $accessToken,
            $this->http->now() + $expiresIn,
            // A server that does not rotate keeps the one it has (RFC 6749 §6).
            $rotated ?? $refreshToken,
            $idToken ?? $session->tokens->idToken,
            $scope === null ? $session->tokens->scopes : self::scopes($scope),
            // The same key for the session's whole life: every process that opens it proves with it.
            $dpopKey,
        );
    }

    /**
     * The attempt this callback belongs to, taken once: the state must be the browser's own, compared in constant
     * time (RFC 9700 §4.7), before anything is redeemed.
     *
     * @param array<string, list<string>> $query
     * @throws SignInRefused
     */
    private function claim(ServerRequestInterface $request, array $query): SignInAttempt
    {
        $state = $query['state'][0] ?? '';
        $expected = $this->readCookie($request, $this->attemptCookie());
        if ($state === '' || $expected === null || !hash_equals($expected, $state)) {
            throw new SignInRefused(SignInRefusal::UnknownAttempt);
        }
        $sealed = $this->attempts->take($state);
        $attempt = $sealed === null ? null : Sealing::openAttempt($this->settings->sessionKeys, $state, $sealed);
        if ($attempt === null) {
            throw new SignInRefused(SignInRefusal::UnknownAttempt);
        }

        return $attempt;
    }

    /**
     * Where to send the browser for \$attempt: the authorization endpoint, with a pushed request when offered.
     *
     * @throws SignInRefused
     */
    private function authorizationUrl(SignInAttempt $attempt): string
    {
        $document = $this->document();
        $endpoint = $document->endpoint(self::AUTHORIZATION) ?? throw self::providerError();
        // The issuer would sign the ID token with another algorithm, which the callback refuses: refused now, before
        // the browser goes there (OpenID Connect Discovery §3, `id_token_signing_alg_values_supported`).
        /** @var mixed $advertised */
        $advertised = $document->metadata['id_token_signing_alg_values_supported'] ?? null;
        if (is_array($advertised) && !in_array($this->settings->idTokenSigningAlgorithm, $advertised, true)) {
            $this->http->logger()->warning(
                'The issuer does not advertise the ID token signing algorithm the client is registered with: {alg}.',
                ['alg' => $this->settings->idTokenSigningAlgorithm],
            );

            throw self::providerError();
        }
        $parameters = [
            'client_id' => $this->settings->clientId,
            'response_type' => 'code',
            'redirect_uri' => $this->settings->redirectUri(),
            'scope' => implode(' ', $this->settings->scopes),
            'state' => $attempt->state,
            'nonce' => $attempt->nonce,
            'code_challenge' => Base64Url::encode(hash('sha256', $attempt->codeVerifier, true)),
            'code_challenge_method' => 'S256',
        ];
        if ($this->settings->audience !== null) {
            $parameters['audience'] = $this->settings->audience;
        }
        // A step-up (RFC 9470 §4): the level, kept only when advertised, and how recent the sign-in must be.
        if ($attempt->acrValues !== null) {
            $parameters['acr_values'] = $attempt->acrValues;
        }
        if ($attempt->maxAge !== null) {
            $parameters['max_age'] = (string) $attempt->maxAge;
        }

        $pushed = $document->endpoint(self::PUSHED);
        if ($pushed === null) {
            // Without a pushed request, the code is bound to the key by its thumbprint (RFC 9449 §10).
            if ($attempt->dpopKey !== null) {
                $parameters['dpop_jkt'] = $attempt->dpopKey->thumbprint();
            }

            return self::withQuery($endpoint, $parameters);
        }
        // RFC 9126: the parameters never reach the address bar. With DPoP, the pushed request carries a proof, which
        // binds the code to the session's key (RFC 9449 §10.1).
        [$form, $headers] = $this->authenticated($parameters);
        [$answer] = $this->call(
            fn (): array => $this->http->postForm(
                self::PUSHED,
                $pushed,
                $form,
                $headers,
                StatusCodeInterface::STATUS_CREATED,
                $this->dpop($attempt->dpopKey),
            ),
        );
        $requestUri = $answer['request_uri'] ?? null;
        $expiresIn = $answer['expires_in'] ?? null;
        if (!is_string($requestUri) || $requestUri === '' || !is_int($expiresIn) || $expiresIn <= 0) {
            throw self::providerError();
        }

        return self::withQuery($endpoint, ['client_id' => $this->settings->clientId, 'request_uri' => $requestUri]);
    }

    /**
     * The callback checked and its code redeemed: RFC 9207's `iss` when the issuer advertises it (or sends it), the
     * error the issuer sent, the token response, the ID token (OpenID Connect Core §3.1.3.7), then userinfo, whose
     * `sub` must be the ID token's (§5.3.2).
     *
     * @param array<string, list<string>> $query
     * @return array{TokenSet, array<string, mixed>, Person}
     * @throws SignInRefused
     */
    private function redeem(array $query, SignInAttempt $attempt): array
    {
        foreach (self::SINGLE as $name) {
            if (count($query[$name] ?? []) > 1) {
                throw self::providerError();
            }
        }
        $document = $this->document();
        $iss = $query['iss'][0] ?? '';
        if ($iss === '' && ($document->metadata['authorization_response_iss_parameter_supported'] ?? null) === true) {
            throw self::providerError();
        }
        if ($iss !== '' && $iss !== $document->issuer) {
            throw self::providerError();
        }
        $error = $query['error'][0] ?? '';
        if ($error !== '') {
            throw new SignInRefused(
                $error === 'access_denied' ? SignInRefusal::AccessDenied : SignInRefusal::ProviderError,
                $error,
            );
        }
        // The code flow only: an implicit or hybrid answer is none this client asked for.
        if (isset($query['id_token']) || isset($query['token'])) {
            throw self::providerError();
        }
        $code = $query['code'][0] ?? '';
        if ($code === '') {
            throw self::providerError();
        }

        $tokenEndpoint = $document->endpoint(self::TOKEN) ?? throw self::providerError();
        [$form, $headers] = $this->authenticated([
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $this->settings->redirectUri(),
            'code_verifier' => $attempt->codeVerifier,
        ], false);
        $key = $attempt->dpopKey;
        [$answer] = $this->call(fn (): array => $this->http->postForm(
            self::TOKEN,
            $tokenEndpoint,
            $form,
            $headers,
            StatusCodeInterface::STATUS_OK,
            $this->dpop($key),
        ));

        $accessToken = $answer['access_token'] ?? null;
        $tokenType = $answer['token_type'] ?? null;
        /** @var mixed $expiresIn */
        $expiresIn = $answer['expires_in'] ?? 0;
        /** @var mixed $refresh */
        $refresh = $answer['refresh_token'] ?? null;
        $refreshToken = is_string($refresh) && $refresh !== '' ? $refresh : null;
        $scope = $answer['scope'] ?? null;
        $idToken = $answer['id_token'] ?? null;
        if (
            !is_string($accessToken)
            || $accessToken === ''
            || !is_string($tokenType)
            || strtolower($tokenType) !== self::tokenType($key)
            || !is_int($expiresIn)
            || $expiresIn < 0
            || ($refresh !== null && $refreshToken === null)
            || ($scope !== null && !is_string($scope))
            || !is_string($idToken)
            || $idToken === ''
        ) {
            throw self::providerError();
        }
        $claims = $this->idTokenClaims($idToken, $attempt->nonce, $document);
        // With max_age asked for, the sign-in must be that recent (OpenID Connect Core §3.1.3.7, step 13).
        /** @var mixed $authTime */
        $authTime = $claims['auth_time'] ?? null;
        if (
            $attempt->maxAge !== null
            && (!is_int($authTime) || $this->http->now() - $authTime > $attempt->maxAge + self::LEEWAY)
        ) {
            throw self::providerError();
        }

        $userinfoEndpoint = $document->endpoint(self::USERINFO) ?? throw self::providerError();
        // A bound token goes as DPoP, with a proof naming it; never as Bearer (RFC 9449 §7.1).
        [$userinfo] = $this->call(fn (): array => $this->http->getJson(
            self::USERINFO,
            $userinfoEndpoint,
            ['Authorization' => ($key === null ? 'Bearer ' : 'DPoP ') . $accessToken],
            $this->dpop($key, $accessToken),
        ));
        if (($userinfo['sub'] ?? null) !== $claims['sub']) {
            throw self::providerError();
        }

        return [
            TokenSet::issued(
                $accessToken,
                $this->http->now() + $expiresIn,
                $refreshToken,
                $idToken,
                self::scopes($scope ?? implode(' ', $this->settings->scopes)),
                // Sealed with the session: every process that opens it makes its proofs with the same key.
                $key,
            ),
            $claims,
            Person::fromClaims($userinfo),
        ];
    }

    /**
     * The ID token's claims, once it is checked as OpenID Connect Core §3.1.3.7 says: signed by the issuer's key named
     * by `kid`, or by its only key for the token's algorithm when the token names none (§10.1: a `kid` is required
     * where several keys could be meant), in the algorithm the client is registered with (step 7, {@see
     * Settings::withIdTokenSigningAlgorithm()}), which must be that key's own, typed `JWT` or not at all; `iss` exactly
     * the issuer; `aud` naming this client, and `azp` this client when there are several audiences or an `azp` at all;
     * `exp` to come and `iat` past, within the leeway; and the attempt's `nonce`, when \$expectedNonce names one (a
     * refreshed ID token answers no authorization request, §12.2).
     *
     * @return array<string, mixed> with `sub` a non-empty string
     * @throws SignInRefused
     */
    private function idTokenClaims(
        #[SensitiveParameter] string $idToken,
        ?string $expectedNonce,
        DiscoveryDocument $document,
    ): array {
        $checked = $this->checkedIdToken($idToken, $expectedNonce, $document);
        if (is_string($checked)) {
            throw self::providerError();
        }

        return $checked;
    }

    /**
     * Why an ID token a refresh returned fails, as `[reason, check]`, or null when it holds (clavia's
     * `docs/design/sdks.md` §5.2): checked as at sign-in but for `nonce` ({@see Authentication::idTokenClaims()}),
     * then against \$previous, the one it replaces, as OpenID Connect Core §12.2 requires: the same `iss`, `sub`, `aud`
     * and `azp`, and the same `auth_time` when \$previous had one. Keys that cannot be read fail it too: the refresh
     * token was spent, and the tokens that came with it cannot be vouched for.
     *
     * @return array{SignInRefusal, non-empty-string}|null
     */
    private function refreshedIdTokenFails(
        #[SensitiveParameter] string $idToken,
        #[SensitiveParameter] string $previous,
        DiscoveryDocument $document,
    ): ?array {
        try {
            $claims = $this->checkedIdToken($idToken, null, $document);
        } catch (SignInRefused $refused) {
            return [$refused->reason, 'keys'];
        }
        if (is_string($claims)) {
            return [SignInRefusal::ProviderError, $claims];
        }
        // The session's own ID token, from its sealed record: checked when it was taken.
        $old = self::payload($previous);
        $check = match (true) {
            $old === null => 'previous',
            ($claims['iss'] ?? null) !== ($old['iss'] ?? null) => 'issuer',
            ($claims['sub'] ?? null) !== ($old['sub'] ?? null) => 'subject',
            self::audiences($claims['aud'] ?? null) !== self::audiences($old['aud'] ?? null) => 'audience',
            ($claims['azp'] ?? null) !== ($old['azp'] ?? null) => 'azp',
            array_key_exists('auth_time', $old) && ($claims['auth_time'] ?? null) !== $old['auth_time'] => 'auth_time',
            default => null,
        };

        return $check === null ? null : [SignInRefusal::ProviderError, $check];
    }

    /**
     * An ID token's claims once checked ({@see Authentication::idTokenClaims()}), or the check it fails.
     *
     * @return array<string, mixed>|non-empty-string
     * @throws SignInRefused when the issuer's keys cannot be read
     */
    private function checkedIdToken(
        #[SensitiveParameter] string $idToken,
        ?string $expectedNonce,
        DiscoveryDocument $document,
    ): array|string {
        $verified = $this->call(
            fn (): ?array => Jws::verified(
                $idToken,
                $this->discovery->keys(),
                ['jwt'],
                untyped: true,
                unnamedKey: true,
                algorithm: $this->settings->idTokenSigningAlgorithm,
            ),
        );
        if ($verified === null) {
            return 'signature';
        }
        $claims = $verified[1];

        $clientId = $this->settings->clientId;
        $now = $this->http->now();
        /** @var mixed $aud */
        $aud = $claims['aud'] ?? null;
        $audiences = is_string($aud) ? [$aud] : (is_array($aud) && array_is_list($aud) ? $aud : null);
        /** @var mixed $azp */
        $azp = $claims['azp'] ?? null;
        /** @var mixed $exp */
        $exp = $claims['exp'] ?? null;
        /** @var mixed $iat */
        $iat = $claims['iat'] ?? null;
        /** @var mixed $nbf */
        $nbf = $claims['nbf'] ?? null;
        /** @var mixed $sub */
        $sub = $claims['sub'] ?? null;
        /** @var mixed $nonce */
        $nonce = $claims['nonce'] ?? null;
        $check = match (true) {
            ($claims['iss'] ?? null) !== $document->issuer => 'issuer',
            $audiences === null, !in_array($clientId, $audiences, true) => 'audience',
            count($audiences) > 1 && $azp === null, $azp !== null && $azp !== $clientId => 'azp',
            !is_int($exp), $now >= $exp + self::LEEWAY => 'exp',
            !is_int($iat), $iat > $now + self::LEEWAY => 'iat',
            $nbf !== null && (!is_int($nbf) || $nbf > $now + self::LEEWAY) => 'nbf',
            array_key_exists('auth_time', $claims) && !is_int($claims['auth_time']) => 'auth_time',
            !is_string($sub), $sub === '' => 'subject',
            $expectedNonce !== null && (!is_string($nonce) || !hash_equals($expectedNonce, $nonce)) => 'nonce',
            default => null,
        };

        return $check ?? $claims;
    }

    /**
     * A compact JWS's claims, read without checking its signature: only for a token this client checked when it took
     * it, such as the session's ID token from its sealed record.
     *
     * @return array<string, mixed>|null
     */
    private static function payload(#[SensitiveParameter] string $token): ?array
    {
        $parts = explode('.', $token);
        $json = count($parts) === 3 ? Base64Url::decode($parts[1]) : null;
        if ($json === null) {
            return null;
        }
        try {
            /** @var mixed $claims */
            $claims = json_decode($json, true, 64, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return null;
        }
        if (!is_array($claims) || array_is_list($claims)) {
            return null;
        }

        /** @var array<string, mixed> $claims */
        return $claims;
    }

    /**
     * An `aud` as the sorted list of its values, a single string as a list of one (RFC 7519 §4.1.3), so two ID tokens
     * naming the same audiences compare equal; null when it is neither.
     *
     * @return list<mixed>|null
     */
    private static function audiences(mixed $aud): ?array
    {
        if (is_string($aud)) {
            return [$aud];
        }
        if (!is_array($aud) || !array_is_list($aud)) {
            return null;
        }
        sort($aud);

        return $aud;
    }

    /**
     * What the application's `onSignedIn` decides: the session's `data`, or a refusal.
     *
     * @param array<string, mixed> $claims
     * @throws SignInRefused
     */
    private function decide(Person $person, array $claims): mixed
    {
        if ($this->onSignedIn === null) {
            return null;
        }
        /** @var mixed $decision */
        $decision = ($this->onSignedIn)($person, $claims);
        if ($decision === false) {
            throw new SignInRefused(SignInRefusal::AccessDenied);
        }
        if ($decision === null) {
            return null;
        }
        if (is_array($decision) && array_key_exists('data', $decision)) {
            return $decision['data'];
        }

        throw new LogicException('onSignedIn returns [\'data\' => …], null, or false to refuse the sign-in.');
    }

    /**
     * The `acr_values` asked for, kept only when discovery's `acr_values_supported` lists every value (§5.1, step
     * 1), or null: none asked for, or one the issuer does not offer.
     *
     * @throws SignInRefused when discovery cannot be read
     */
    private function advertised(?string $asked): ?string
    {
        $values = self::scopes($asked ?? '');
        if ($values === []) {
            return null;
        }
        /** @var mixed $supported */
        $supported = $this->document()->metadata['acr_values_supported'] ?? null;
        if (!is_array($supported)) {
            return null;
        }
        foreach ($values as $value) {
            if (!in_array($value, $supported, true)) {
                return null;
            }
        }

        return implode(' ', $values);
    }

    /**
     * Whose sessions a logout token ends, `['sid', $sid]` or `['sub', $sub]`, once it is checked as Back-Channel
     * Logout §2.6 says; or why it is refused.
     *
     * @return array{'sid'|'sub', non-empty-string}|non-empty-string
     * @throws RuntimeException when the replay cache cannot answer
     */
    private function logoutTarget(#[SensitiveParameter] string $token): array|string
    {
        // No call to the issuer while the token is checked (clavia-auth/clavia-php#52): an issuer may post it and
        // answer nothing else until it is answered (§2.5; the OpenID Foundation's suite does). The issuer is the
        // configured one, which discovery must name exactly (OpenID Connect Discovery §4.3), and the keys those already
        // held, fetched only for one they lack.
        $issuer = $this->discovery->issuer()->url;
        try {
            // §2.6 steps 2 and 3: `typ`, when there is one, is `logout+jwt`; the issuer's key, with its algorithm.
            $verified = Jws::verified(
                $token,
                $this->discovery->keys()->known(),
                ['logout+jwt'],
                untyped: true,
                unnamedKey: true,
                // Signed as an ID token is (§2.4): with the algorithm the client is registered with.
                algorithm: $this->settings->idTokenSigningAlgorithm,
            );
        } catch (IssuerUnavailable) {
            return 'issuer_unavailable';
        }
        if ($verified === null) {
            return 'signature';
        }
        $claims = $verified[1];
        $now = $this->http->now();
        /** @var mixed $aud */
        $aud = $claims['aud'] ?? null;
        $audiences = is_string($aud) ? [$aud] : (is_array($aud) && array_is_list($aud) ? $aud : null);
        $iat = $claims['iat'] ?? null;
        $exp = $claims['exp'] ?? null;
        /** @var mixed $events */
        $events = $claims['events'] ?? null;
        /** @var mixed $sid */
        $sid = $claims['sid'] ?? null;
        /** @var mixed $sub */
        $sub = $claims['sub'] ?? null;
        $jti = $claims['jti'] ?? null;

        // §2.6 step 4, the ID token's rules that apply: iss, aud, iat, exp.
        if (($claims['iss'] ?? null) !== $issuer) {
            return 'issuer';
        }
        if ($audiences === null || !in_array($this->settings->clientId, $audiences, true)) {
            return 'audience';
        }
        if (!is_int($iat) || abs($now - $iat) > self::LOGOUT_TOKEN_WINDOW) {
            return 'iat';
        }
        if ($exp !== null && (!is_int($exp) || $now >= $exp + self::LEEWAY)) {
            return 'exp';
        }
        // Steps 5 to 7: the event, as a JSON object; a sid or a sub; no nonce, so an ID token is never one.
        if (!is_array($events) || !is_array($events[self::BACK_CHANNEL_LOGOUT_EVENT] ?? null)) {
            return 'event';
        }
        $sid = is_string($sid) && $sid !== '' ? $sid : null;
        $sub = is_string($sub) && $sub !== '' ? $sub : null;
        if ($sid === null && $sub === null) {
            return 'subject';
        }
        if (array_key_exists('nonce', $claims)) {
            return 'nonce';
        }
        if (!is_string($jti) || $jti === '') {
            return 'jti';
        }
        // Each token once, claimed after every other check, so a forged token spends nothing. Remembered for as long
        // as it could still be accepted, counted from its own iat (until LOGOUT_TOKEN_WINDOW past it, which may be
        // ahead of now), with the leeway again for processes whose clocks differ, and a second for a cache that
        // counts whole seconds: a token dated ahead is never accepted again the moment its claim expires.
        $seen = Base64Url::encode(hash('sha256', $issuer . ' ' . $jti, true));
        $ttl = max(1, $iat + self::LOGOUT_TOKEN_WINDOW - $now) + self::LEEWAY + 1;
        if (!$this->replays->claim('logout:' . $seen, $ttl)) {
            return 'replayed';
        }

        return $sid !== null ? ['sid', $sid] : ['sub', $sub];
    }

    /** `400` `invalid_request`, never cached (Back-Channel Logout §2.8); the reason logged, never the token. */
    private function logoutRefused(string $reason): ResponseInterface
    {
        $this->http->logger()->info('A back-channel logout was refused: {reason}.', [
            'reason' => $reason,
            'code' => 'invalid_request',
        ]);

        return $this->responses->createResponse(StatusCodeInterface::STATUS_BAD_REQUEST)
            ->withHeader('Content-Type', 'application/json')
            ->withHeader('Cache-Control', 'no-store')
            ->withBody($this->streams->createStream(json_encode(['error' => 'invalid_request'], JSON_THROW_ON_ERROR)));
    }

    /**
     * The form and headers that authenticate this client (RFC 6749 §2.3.1): the secret in `Authorization`, each
     * part form-encoded (`client_secret_basic`), or in the form (`client_secret_post`). With
     * `client_secret_basic`, \$withId keeps the `client_id` an authorization request carries anyway.
     *
     * @param array<string, string> $form
     * @return array{array<string, string>, array<string, string>}
     */
    private function authenticated(array $form, bool $withId = true): array
    {
        $clientId = $this->settings->clientId;
        if ($this->settings->clientAuthentication === ClientAuthentication::ClientSecretPost) {
            return [['client_id' => $clientId, 'client_secret' => $this->settings->secret()] + $form, []];
        }
        if (!$withId) {
            unset($form['client_id']);
        }

        return [$form, [
            'Authorization' => 'Basic '
                . base64_encode(urlencode($clientId) . ':' . urlencode($this->settings->secret())),
        ]];
    }

    /** @throws SignInRefused */
    /**
     * \$refreshToken given back (RFC 7009 §2.1), with the client's authentication, when the issuer names a
     * revocation endpoint. Best effort: a failure is logged already, by endpoint, problem and status, and the
     * sign-out goes on.
     */
    private function revoke(DiscoveryDocument $document, #[SensitiveParameter] string $refreshToken): void
    {
        $endpoint = $document->endpoint(self::REVOCATION);
        if ($endpoint === null) {
            return;
        }
        [$form, $headers] = $this->authenticated([
            'token' => $refreshToken,
            'token_type_hint' => 'refresh_token',
        ], false);
        try {
            $this->http->postFormForStatus(self::REVOCATION, $endpoint, $form, $headers);
        } catch (IssuerUnavailable) {
            // Logged by IssuerHttp; the session is already gone here.
        }
    }

    /** Discovery, or null when it cannot be read (the failure logged already): a sign-out goes on without it. */
    private function documentOrNull(): ?DiscoveryDocument
    {
        try {
            return $this->discovery->document();
        } catch (IssuerUnavailable) {
            return null;
        }
    }

    private function document(): DiscoveryDocument
    {
        return $this->call(fn (): DiscoveryDocument => $this->discovery->document());
    }

    /**
     * \$work, with the issuer's failures as refusals: `unreachable` when nothing answered, `provider_error`
     * otherwise. \$work's own failures are logged already, by endpoint, problem and status.
     *
     * @template T
     * @param Closure(): T $work
     * @return T
     * @throws SignInRefused
     */
    private function call(Closure $work): mixed
    {
        try {
            return $work();
        } catch (IssuerUnavailable $error) {
            throw new SignInRefused(
                $error->problem === IssuerProblem::Unreachable
                    ? SignInRefusal::Unreachable
                    : SignInRefusal::ProviderError,
                $error->errorCode,
                $error,
            );
        }
    }

    /**
     * The page a refusal answers with, the cookies given set on it, never cached; the refusal logged by reason and
     * code.
     *
     * @param list<string> $cookies
     */
    private function failed(SignInRefused $refused, ServerRequestInterface $request, array $cookies): ResponseInterface
    {
        $this->http->logger()->log(
            in_array($refused->reason, [SignInRefusal::UnknownAttempt, SignInRefusal::AccessDenied], true)
                ? LogLevel::INFO
                : LogLevel::WARNING,
            'A sign-in was refused: {reason}.',
            ['kind' => $refused->kind()->value, 'reason' => $refused->reason->value, 'code' => $refused->errorCode],
        );
        $page = $this->signInFailed === null
            ? $this->page($refused->status(), 'Sign-in failed.')
            : ($this->signInFailed)($refused, $request);
        foreach ($cookies as $cookie) {
            $page = $page->withAddedHeader('Set-Cookie', $cookie);
        }

        return $page->withHeader('Cache-Control', 'no-store');
    }

    /** @param list<string> $cookies */
    private function redirect(string $location, array $cookies): ResponseInterface
    {
        $response = $this->responses->createResponse(StatusCodeInterface::STATUS_SEE_OTHER)
            ->withHeader('Location', $location)
            ->withHeader('Cache-Control', 'no-store');
        foreach ($cookies as $cookie) {
            $response = $response->withAddedHeader('Set-Cookie', $cookie);
        }

        return $response;
    }

    /**
     * A `Set-Cookie` value (§2, _Cookies_): `Path=/`, no `Domain`, `HttpOnly`, `SameSite=Lax`, and `Secure` but over
     * plain http to this machine. A \$maxAge of 0 deletes the cookie.
     */
    private function cookie(string $name, #[SensitiveParameter] string $value, int $maxAge): string
    {
        return $name . '=' . $value . '; Path=/; Max-Age=' . $maxAge . '; HttpOnly; SameSite=Lax'
            . ($this->settings->secureCookies() ? '; Secure' : '');
    }

    /** The cookie \$name the request carries, from the server's cookie parameters or its `Cookie` header. */
    private function readCookie(ServerRequestInterface $request, string $name): ?string
    {
        /** @var mixed $value */
        $value = $request->getCookieParams()[$name] ?? null;
        if (is_string($value)) {
            return $value;
        }
        foreach ($request->getHeader('Cookie') as $header) {
            foreach (explode(';', $header) as $pair) {
                $parts = explode('=', $pair, 2);
                if (count($parts) === 2 && trim($parts[0]) === $name) {
                    return trim($parts[1]);
                }
            }
        }

        return null;
    }

    /**
     * The request's query, every value of each name in order, decoded as a form is (`+` a space), as a browser
     * sent it: PHP's own parsing would rename and nest some names.
     *
     * @return array<string, list<string>>
     */
    private static function query(ServerRequestInterface $request): array
    {
        return self::form($request->getUri()->getQuery());
    }

    /**
     * A query or an `application/x-www-form-urlencoded` body, every value of each name in order (`+` a space).
     *
     * @return array<string, list<string>>
     */
    private static function form(string $encoded): array
    {
        $values = [];
        if ($encoded === '') {
            return [];
        }
        foreach (explode('&', $encoded) as $pair) {
            if ($pair === '') {
                continue;
            }
            $parts = explode('=', $pair, 2);
            $values[urldecode($parts[0])][] = urldecode($parts[1] ?? '');
        }

        return $values;
    }

    /** @param array<string, string> $parameters */
    private static function withQuery(string $url, array $parameters): string
    {
        return $url . (str_contains($url, '?') ? '&' : '?') . http_build_query($parameters, '', '&', PHP_QUERY_RFC3986);
    }

    /** 256 random bits, base64url: a state, a nonce, or a PKCE verifier (43 characters, RFC 7636 §4.1). */
    /** @return list<string> the scopes a space-separated `scope` names (RFC 6749 §3.3) */
    private static function scopes(string $scope): array
    {
        $scopes = [];
        foreach (explode(' ', $scope) as $granted) {
            if ($granted !== '') {
                $scopes[] = $granted;
            }
        }

        return $scopes;
    }

    private static function random(): string
    {
        return Base64Url::encode(random_bytes(32));
    }

    /** What a call to the issuer needs to carry a proof by \$key, or null without DPoP. */
    private function dpop(?DpopKey $key, #[SensitiveParameter] ?string $accessToken = null): ?DpopCall
    {
        return $key === null ? null : new DpopCall($key, $this->nonces, $accessToken);
    }

    /**
     * The `token_type` a token answer must name (RFC 9449 §5): `DPoP` when it answers a request with a proof by
     * \$key, `Bearer` otherwise. A `Bearer` token answering a proof is one the issuer did not bind, and would be sent
     * as `DPoP`; a `DPoP` token answering none is bound to a key this client does not hold: both are refused.
     */
    private static function tokenType(?DpopKey $key): string
    {
        return $key === null ? 'bearer' : 'dpop';
    }

    private static function providerError(): SignInRefused
    {
        return new SignInRefused(SignInRefusal::ProviderError);
    }
}
