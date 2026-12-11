# Changelog

All notable changes to this package are recorded here. It follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `Authentication::idToken()` (#65, clavia's `docs/design/sdks.md` §5.2, §6): the session's compact ID token, or null
  without a session. It reads the session as `session()` does, takes no lock and refreshes nothing: an ID token past
  its `exp` still records the sign-in. It proves the sign-in to this client, to pass as `id_token_hint` or to show
  the person their own session; it is not a credential for an API, and `send()` still attaches the access token only.

### Changed

- An ID token a refresh returns is checked as at sign-in but for `nonce`, then against the one it replaces as OpenID
  Connect Core §12.2 requires: the same `iss`, `sub`, `aud` and `azp`, and the same `auth_time` when the old one had
  one. One that passes replaces the old; a refresh without one keeps the old. One that fails now ends the session, as
  `invalid_grant` does (`accessToken()` and `send()` return null), logged as `provider_error` by the check that
  failed, and the refresh token the issuer sent with it is revoked, best effort. Until now it threw `provider_error`
  and kept a session whose refresh token was already spent. Clavia sends no ID token at a refresh: nothing changes
  against it.

## [0.3.0] - 2026-12-06

Tested against Clavia 0.7.0, the oldest release it supports now, and Clavia's `edge`. DPoP proofs and tokens signed
with RFC 9864's `Ed25519`, as Clavia 0.7.0 accepts and advertises them, beside the deprecated `EdDSA`.

**Before upgrading:** Clavia 0.7.0 or later is required. Nothing changes in the SDK's own API.

### Added

- RFC 9864's `Ed25519` beside `EdDSA` (#62, clavia's `docs/design/dpop.md` §12):
  - a DPoP proof may be signed `Ed25519`; `dpop_signing_alg_values_supported` in the protected resource metadata
    and the `algs` of every `DPoP` challenge are `ES256 Ed25519 EdDSA RS256`, as Clavia's. A token bound under one
    name is used under the other with the same key: the thumbprint does not record the algorithm (RFC 9864 §5);
  - a token (an access token, an ID token, a logout token) may be signed `Ed25519`, and
    `Settings::withIdTokenSigningAlgorithm('Ed25519')` is accepted. An Ed25519 key published without `alg` serves
    both names; one that names its `alg` serves that one only (RFC 9864 §7).
- The Management API client follows Clavia 0.7.0's document (`ManagementClient::RELEASE`): resource servers'
  `allow_openly_registered_clients` and the `phishing_resistant` MFA policy, clients' `registration.access` and the
  `registration` filter, connections' `offer_passkeys`, and the `user.password_removed` audit event.

### Changed

- `EdDSA` is verified by the SDK's own alias over the library's `Ed25519`, no longer by `web-token/jwt-library`'s
  `EdDSA` class, deprecated in 4.3 and a candidate for removal in 5.0; Psalm's suppression for it is gone. Nothing
  changes for a caller.

### Deprecated

- `EdDSA`, for DPoP proofs and tokens alike (RFC 9864 §4.1.2): it is removed with Clavia's 1.0.0, in the release of
  this package for it. Sign with `Ed25519`: the key is unchanged, only the name differs.

## [0.2.0] - 2026-11-30

Tested against Clavia 0.6.1, the oldest release it supports, and Clavia's `edge`. Sign-in for server-rendered
applications (`Clavia\Sdk\Application`): sessions, refresh serialised across processes, sign-out, back-channel
logout, step-up and DPoP, with an example application. The Management API client (`Clavia\Sdk\Management`),
generated from the release's document. The OpenID Foundation's relying-party plans run nightly: Basic RP and
Back-Channel RP logout pass, and Config RP but for one module the core fails too (`conformance/README.md`).

**Before upgrading:** a `match` over `ClaviaError::kind()` with no `default` needs an arm for the new
`ErrorKind::ManagementError`, and `web-token/jwt-library` 4.3 or later is required (see Changed).

### Added

- `Clavia\Sdk\Application`, sign-in for server-rendered applications (#2). A person can sign in, and the application
  can read their session and call an API with a token that stays fresh, and sign out; a session ended at the issuer
  ends here too, and an API asking for a stronger sign-in leads to a step-up.
  - **`Authentication`**, with `beginSignIn()` and `completeSignIn()` (#19), PSR-7 in and out, as clavia's
    `docs/design/sdks.md` §5.1 says:
    - the sign-in makes a `state`, a `nonce` and a PKCE verifier (S256), keeps the attempt for ten minutes, sealed,
      and binds the browser to it with `__Host-clavia_tx`. The request is pushed (RFC 9126) whenever discovery names
      the endpoint, and the browser is sent with `client_id` and `request_uri` alone. A `return_to` that is not a
      local path is refused with `400`;
    - the callback compares the `state` with the cookie in constant time and takes the attempt once, before anything
      is redeemed (`unknown_attempt`). It checks RFC 9207's `iss`, redeems the code with the verifier, and checks the
      ID token as OpenID Connect Core §3.1.3.7 says: the issuer's key by `kid` (its only key for the token's algorithm
      when the token names none, §10.1; #51), in the client's registered algorithm, which must be that key's own
      (step 7; #55), typed `JWT` or not at all, `iss`, `aud`, `azp`, `exp`, `iat` and the `nonce`, with 30 seconds of
      leeway. Userinfo's `sub` must be the ID token's;
    - an `onSignedIn` hook gives the session's `data`, or refuses (`access_denied`); a `signInFailed` hook renders
      the page a refusal answers with, "Sign-in failed." by default;
    - the session gets a new `Handle`, is sealed and indexed by `sid` and `sub`, and kept for the idle lifetime;
      `__Host-clavia_session` is set for the absolute lifetime and the browser sent `303` to its return path. The
      attempt cookie is deleted whatever happens.
  - **`Authentication::session()` and `accessToken()`** (#20), as §5.2 says:
    - `session()` gives a `CurrentSession`, the person, the scopes and the `data`, never a token, or null. A cookie
      that is not a handle is no session, without asking the store, and neither is a record that does not open. A
      session ends past its absolute lifetime however active, and after its idle lifetime unused; when it was last
      seen is written back at most once a minute, and the store keeps it for its idle lifetime, never past its end;
    - `accessToken()` refreshes the access token within a minute of its expiry (RFC 6749 §6), under the session's
      lock: it reads the session again, refreshes only if it is still due, and saves. However many requests ask at
      once, in however many processes, the refresh token is presented once and they all take the new token. The
      handle never changes. A refresh token the issuer does not rotate is kept, and so are the ID token and scopes
      it does not send again; a new ID token is checked as at sign-in and must name the same person (OpenID Connect
      Core §12.2);
    - an `invalid_grant` ends the session, and `accessToken()` gives null, so the person signs in again. Any other
      failure throws `SignInRefused` (`provider_error` or `unreachable`) and keeps the session, since its refresh
      token was not spent. A session without a refresh token ends with its access token.
  - **`Authentication::signOut()`** (#21), `POST {base}/sign-out`, as §5.3 says:
    - a request whose `Origin` is not exactly `appUrl` (scheme, host and port), or that has none, is refused with
      `403` and changes nothing; any other method than `POST` is a `405`: an image tag on another site cannot sign
      anyone out. Since a browser leaves its scheme's default port out of `Origin`, `Settings` refuses an `appUrl`
      that writes it (`:443` for https, `:80` for http), rather than let every sign-out fail (#42);
    - the session is destroyed first, then its refresh token revoked (RFC 7009, `token_type_hint=refresh_token`,
      with the client's authentication) when discovery names a revocation endpoint. Best effort: a failure is logged
      by endpoint, problem and status, and the sign-out goes on;
    - the browser is sent `303` to the end-session endpoint (OpenID Connect RP-Initiated Logout 1.0) with
      `id_token_hint`, `client_id`, `post_logout_redirect_uri` (`appUrl` + `signedOutPath`) and a new `state`; to
      `signedOutPath` itself when there is no session, or the issuer names no end-session endpoint. The session
      cookie is cleared in every case.

    Register `appUrl` + `signedOutPath` (`/` by default) as the client's post-logout redirect URI.
  - **`Authentication::backChannelLogout()`** (#22), as §5.4 says: `POST {base}/backchannel-logout` takes the logout
    token the issuer posts whenever a session ends there (an operator, a deactivation, a SCIM deprovisioning), and
    ends every session of its `sid`, or of its `sub` when it names no `sid`. The token is checked as OpenID Connect
    Back-Channel Logout 1.0 §2.6 says: `typ` `logout+jwt` when it has one; the issuer's key by `kid` (or its only key
    for the token's algorithm, as for an ID token), in the client's registered algorithm, which must be that key's own
    (#55); `iss`; `aud` this client; `iat` within five minutes either way, and `exp` when it has one; the back-channel
    logout event; a `sid` or a `sub`; no `nonce`; and its `jti` claimed once, after every other check. The check calls
    the issuer only for a key none of those held is (#52): `iss` is compared with the configured issuer, and the keys
    are those already held, fetched again past an hour (`KeySet::KNOWN_SECONDS`) rather than five minutes. An issuer may
    post the token and answer nothing else until it is answered, as the OpenID Foundation's suite does. Give `Discovery`
    a PSR-16 cache your processes share, so the keys a sign-in read are held when the logout comes.
    It answers `200`, or `400` `{"error":"invalid_request"}` for a token refused or a request that is not one form
    with one `logout_token`, never cached (§2.8); a refusal is logged by its reason, never with the token. Register
    `{appUrl}{base}/backchannel-logout` as the client's back-channel logout URI. `Authentication` now takes a
    `ReplayCache` after the attempt store, where the tokens are remembered: `RedisReplayCache` in production,
    `InMemoryReplayCache::forDevelopment()` in development.
  - **Step-up** (#22), as §5.5 says:
    - `StepUpRequired::fromResponse()` reads an API's answer: a `401` whose `Bearer` or `DPoP` challenge says
      `error="insufficient_user_authentication"` (RFC 9470 §3) is a `StepUpRequired`, with its `acrValues` and
      `maxAge`; any other answer is null. It joins the closed set as `ErrorKind::StepUpRequired`, and its
      `signInPath()` is the sign-in route asking for that level, with the page to come back to;
    - the sign-in route takes `acr_values`, sent only when discovery's `acr_values_supported` lists every value, and
      `max_age`, a number of seconds (`400` otherwise), after which the ID token's `auth_time` must be that recent
      (OpenID Connect Core §3.1.3.7);
    - the callback ends the session the browser already had once the new one is made, so a step-up replaces it.
  - **`Authentication::send()`** (#24), the PSR-18 counterpart of `@clavia-auth/core`'s `clavia.fetch()`: it sends
    an API call through the SDK's PSR-18 client with the session's access token, refreshed first when due as
    `accessToken()` does. The token goes as `Bearer`, or, when it is bound to the session's DPoP key, as `DPoP` with a
    proof naming the call's method and URL (without query or fragment) and the token (`ath`); the call is sent once
    more when the API asks for a nonce (`use_dpop_nonce`). An API asking for a stronger sign-in throws
    `StepUpRequired`; any other answer comes back as it is. Without a session it returns null and sends nothing.
  - **DPoP** (#24), RFC 9449, opt-in with `Settings::withDpop()` (`dpop`, off by default), for a client registered
    with `dpop_bound_access_tokens`, as §2 _DPoP (application)_ says:
    - each session gets an ES256 key of its own, a `DpopKey`, made at sign-in and sealed with the attempt
      (`SignInAttempt::$dpopKey`) and then the session (`TokenSet::$dpopKey`): every process proves with the same key,
      and it never leaves the server (no `var_dump()` shows it). Proofs are signed by the SDK's own code on
      `ext-openssl`, never by the JOSE library;
    - the pushed request carries a proof, which binds the code to the key (§10.1), or the authorization request a
      `dpop_jkt` when the issuer has no pushed requests (§10); the token request, userinfo (with the token as `DPoP`,
      and `ath`) and the refresh carry proofs too. A token answer must be `token_type` `DPoP` when a proof was sent
      and `Bearer` otherwise: anything else is `provider_error`;
    - a `use_dpop_nonce` answer (§8, §9) is followed once with the nonce it gives, never in a loop; the nonce is kept
      per origin for the next proofs while the `Authentication` lives.

    The sealed records gain the key (`dpopKey`, null without DPoP); a record without the member opens without a key.
    `StepUpRequired::fromResponse()` reads challenges with the parser `send()` reads nonces with: no change.
  - **`RequireSession`**, a PSR-15 middleware: the request goes on with its `CurrentSession` as the attribute
    `RequireSession::ATTRIBUTE`, or the browser is sent `303` to `{base}/sign-in` with the page it asked for as
    `return_to` (`/` when that is not a local path).
- **`examples/app`**, a server-rendered application on `Clavia\Sdk\Application` under PHP's built-in server, behind
  `Routes` and `RequireSession`, with the Redis stores (#23). The end-to-end tests drive it over HTTP through Clavia's
  own pages, at the release this package states and at `edge`: sign-in, a refresh past an access token's lifetime,
  twenty parallel `accessToken()` calls across two processes making one refresh, sign-out at Clavia, back-channel
  logout when an operator ends the session, and a step-up with an authenticator app (`test/E2e/README.md`). Its
  `/api` calls the API through `send()`, and `CLAVIA_DPOP=1` turns DPoP on: a client registered with
  `dpop_bound_access_tokens` signs in, refreshes and calls userinfo with tokens Clavia refuses as `Bearer` (#24).

    The cookies are `__Host-`, `Secure`, `HttpOnly`, `SameSite=Lax` and `Path=/`; over `http://localhost` in
    development, the same without the prefix and `Secure`.
  - **`Settings`**, checked at start: the issuer, the client and its secret (`client_secret_basic` by default, or
    `client_secret_post`), `appUrl` (an https origin; plain http only to this machine, in development), the session
    keys, `withScopes()` (`openid profile email` by default, `openid` always), `withAudience()`,
    `withAbsoluteLifetime()` (7 days by default, 5 minutes to 90 days), `withIdleLifetime()` (1 day by default, 1
    minute to the absolute lifetime; left at its default, never longer than it), `withBase()` (`/auth`) and
    `withSignedOutPath()` (`/`, a local path; `signedOutUrl()` is `appUrl` and it), and
    `withIdTokenSigningAlgorithm()` (#55): the client's registered `id_token_signed_response_alg`, `RS256` by default
    as Clavia signs. ID tokens and logout tokens are held to it (OpenID Connect Core §3.1.3.7 step 7; Back-Channel
    Logout 1.0 §2.4), whatever other algorithms the issuer's keys are for, and a sign-in begins only when discovery
    advertises it, when it lists any. A client registered with another algorithm needs the setting.
    `Settings::fromEnvironment()` reads `CLAVIA_ISSUER`, `CLAVIA_CLIENT_ID`, `CLAVIA_CLIENT_SECRET`, `CLAVIA_APP_URL`
    and `CLAVIA_SESSION_KEY`.
  - **`Routes`**, a PSR-15 handler serving `GET {base}/sign-in`, `GET {base}/callback`, `POST {base}/sign-out` and
    `POST {base}/backchannel-logout`; any other path is a `404`, another method a `405`.
  - **`SignInRefused`**, with its `SignInRefusal` (`unknown_attempt`, `access_denied`, `provider_error`,
    `unreachable`) and `status()`, joins the closed set as `ErrorKind::SignInRefused`. It keeps the issuer's `error`
    code (`errorCode`), never its description; refusals are logged by reason and code.
  - **The values:**
    - `Session` (the person, their tokens, its times, and the application's own `data`, at most 4 KiB of JSON);
    - `Person` and `TokenSet` (whose tokens no `var_dump()` shows);
    - `SignInAttempt`;
    - `ReturnTo`, a local path, refused rather than repaired, which closes an open redirect after sign-in.
  - **`Handle`:** what the browser holds, 256 random bits in one canonical encoding. A store keeps the session
    under its SHA-256 and never sees the handle.
  - **`SessionKeys`:** records are sealed with AES-256-GCM, with what they are kept under as associated data. A
    list of 32-byte keys rotates them: the first seals, all of them open. `SessionKeys::fromEnvironment()` reads
    `CLAVIA_SESSION_KEY`, one key or several.
  - **The ports `SessionStore` and `AttemptStore`:**
    - `SessionStore::exclusively()` serialises a session's refresh, and refuses a nested call for the same key
      rather than wait on itself;
    - `InMemorySessionStore::forDevelopment()` and `InMemoryAttemptStore::forDevelopment()` serve development;
    - `Testing\SessionStoreContract` and `Testing\AttemptStoreContract` are the PHPUnit tests an application's
      own stores run.
  - **`Redis\RedisSessionStore` and `Redis\RedisAttemptStore`**, on `ext-redis`, for production:
    - sessions are indexed by `sid` and `sub`, so `destroyBySid()` and `destroyBySubject()` end them, and every write
      that touches more than one key is one Lua script;
    - `exclusively()` takes a lock with `SET NX PX` and a random token, for a 10-second lease, waits up to 15 seconds
      for another process's, and releases it only if it is still its own;
    - an attempt is read and removed in one script, so one callback alone gets it.

    They need Redis 7.0 or later, standalone or Sentinel, not a Cluster, and a client with no serializer or prefix of
    its own.
- `Clavia\Sdk\Management`, a client for Clavia's Management API (#3), generated from the document of the Clavia release
  this package states (0.6.1), as clavia's `docs/design/sdks.md` §5.7 says:
  - **`ManagementClient`**, one method per operation, grouped by tag: `$clavia->users()->create([...])`,
    `$clavia->clients()->rotateSecret($clientId)`, `$clavia->roles()->listUsers($roleId)`. A method is its
    `operationId` without its tag's noun, as in `@clavia-auth/core`; its arguments are the path parameters, then the
    body, then the query. `ManagementClient::RELEASE` and `ManagementClient::SCOPES` say what it was made from;
  - **`Schemas`**, every schema of the document as a Psalm array shape (`@psalm-import-type User from Schemas`), so a
    body or an answer that does not fit fails static analysis. A sealed shape takes no field it does not name, as
    the API refuses one;
  - the base URL and the audience are taken as given, never worked out from the issuer. The base URL is held to the
    issuer's rule (https; plain http only to this machine, in development) and ends with `/api/v1`. A path parameter
    is percent-encoded into its segment, and refused when it is empty, `.` or `..`, before anything is sent. No
    redirect is followed;
  - **`ClientCredentials`**, the client's own token by client credentials (RFC 6749 §4.4) from the token endpoint
    discovery names, `client_secret_basic` or `client_secret_post`, with the scopes asked for or none. It is kept
    until a minute before it expires, in the `Discovery`'s PSR-16 cache so every process shares it. A `401` that
    refuses the token takes a new one and the call is sent again, once; nothing else is retried. A refused client is
    an `IssuerUnavailable` with its `errorCode` (`invalid_client`), as at every endpoint of the issuer;
  - **`ManagementError`** joins the closed set as `ErrorKind::ManagementError`: the RFC 9457 problem document's
    `status`, `type`, `title`, `detail` and `errors` (`ProblemDetail`: `pointer` or `parameter`, and `detail`); a
    refused token's `errorCode` and `challenge`; a `429` or `503`'s `retryAfter`, in seconds; a null `status` when
    nothing answered. Its message names the status and the code only, and failures are logged by operation, status
    and code;
  - bytes go and come as they are: `Binary` (a PSR-7 stream and its type) for a logo or a job's output, a string or
    a stream for an import.

  `composer contract` writes the client again from `contract/management-api.yaml`; `--fetch` downloads the stated
  release's document first, and CI fails when the client and that document part.
- **`KeySet::onlyKeyFor($alg)`**: the issuer's one signing key whose own algorithm is `$alg`, or null when its set
  holds none or several (#51). OpenID Connect Core §10.1 asks a token for a `kid` only where several keys could be
  meant, and the SDK takes an ID token or a logout token naming none on that key. Keys for other algorithms don't
  count, and the header never chooses a key's algorithm. An access token must still name its key. A key published
  without a `kid` is now kept for this, and is never picked by `key()`.

### Changed

- **`ErrorKind` has a fifth case, `ManagementError`.** A `match` over `$error->kind()` with no `default` needs an
  arm for it.
- **`web-token/jwt-library` 4.3 or later** is required (it was 4.1.11): 4.3 deprecates the APIs this package's
  tests used, and their replacements exist from 4.3 only. Nothing changes for an application.
- **`IssuerUnavailable` carries the OAuth 2.0 `error` code of an error answer** (`errorCode`), when a form `POST` to the
  issuer (the token, pushed authorization request and introspection endpoints) is answered `400` or `401` with one
  (RFC 6749 §5.2). Nothing else of the body is read, never its `error_description`. The code is logged with the
  endpoint, the problem and the status, so a refused client (`invalid_client`) is told from an outage, and kept in
  `SignInRefused::$errorCode`.
- **A route's `acr` and `max_age` no longer apply to a client acting as itself.** That is a token whose `sub` is its
  `client_id` (RFC 9068 §2.2), now `Api\AccessToken::$machine`. Such a token has no person to step up, so it was
  refused with a challenge it could never meet. Clavia's own Management API already lets it through
  (clavia-auth/clavia#268). Its audience and scopes are still checked, and a token with no `sub` is still held to
  `Requirements::withAcr()` and `withMaxAge()`. An API that wants a person on a route checks `$token->sub !== null`.

### Fixed

- **A trailing newline no longer passes a "these characters, nothing else" check.** In PCRE, `$` also matches before a
  final newline, so `"read:reports\n"` passed the scope, `acr` and quotable checks of `Api\Requirements`,
  `Api\Verifier` and `Api\ProtectedResourceMetadata`, as did a token in an `Authorization` header and base64url. Every
  anchored pattern now ends at the true end of the string (`D`), and a test keeps it so. Values written into a
  challenge header were the concern; PSR-7 implementations refuse a newline in a header anyway.

## [0.1.0] - 2026-11-29

Tested against Clavia 0.6.1, the oldest release it supports, and Clavia's `edge`. The first release: access token
checks for a PHP API, on PSR-7, PSR-15, PSR-17 and PSR-18. Sign-in for applications (`Clavia\Sdk\Application`)
and the Management API client (`Clavia\Sdk\Management`) come in later releases.

### Added

- **`Clavia\Sdk\Api\RequireAccessToken`**, a PSR-15 middleware that lets a request through only with an access
  token good for the API and for the route's `Requirements`. The token reaches the handler as the
  `AccessToken::class` attribute. It checks through a `Verifier`, configured with the `Discovery`, the API's
  `audience`, its public `url`, a `ReplayCache`, and optionally `Introspection` and a `leeway`:
  - The token is read from the `Authorization` header only, as `Bearer` or `DPoP`, never from the query or the
    body.
  - A JWT (RFC 9068) is verified with the issuer's key by `kid`, and with that key's own algorithm, never the one
    its header names. Then `typ` `at+jwt`, `iss` exactly the issuer, `aud` before any scope, and `exp` with the
    leeway (30 seconds by default, 0 to 120).
  - An opaque token is asked of the introspection endpoint (RFC 7662) with `Introspection::asClient()`. The answer
    is kept only with `cachedFor()`, at most 60 seconds, for that API alone.
  - A token bound to a key needs `DPoP` and its proof (RFC 9449 §7), checked as Clavia checks its own:
    - ES256, EdDSA or RS256, never PS256;
    - the request's method;
    - the API's configured URL and the request's path, never the `Host` header;
    - made at most 60 seconds ago and 5 ahead;
    - the token's hash and the key the token is bound to;
    - and its `jti` once.

    A bound token sent as `Bearer`, or an unbound one as `DPoP`, is refused.
  - `Requirements::scopes()`, `->withAcr()` and `->withMaxAge()` say what a route needs: scopes
    (`403 insufficient_scope`), and a sign-in level or a recent sign-in (`401 insufficient_user_authentication`,
    RFC 9470), which is how an API asks for a step-up.
- **`Clavia\Sdk\Api\TokenRefused`**: every refusal, with its `TokenRefusal`, renders its own response. That is the
  status, `WWW-Authenticate` (`Bearer` or `DPoP` with its `algs`; `error`, `scope`, `acr_values`, `max_age`,
  `resource_metadata`) and `Cache-Control: no-store`. An issuer that cannot be reached is a `503`, with no
  challenge.
- **`Clavia\Sdk\Api\ProtectedResourceMetadata`**, a PSR-15 handler for `/.well-known/oauth-protected-resource`
  (RFC 9728), at `Verifier::metadataUrl()`.
- **`Clavia\Sdk\Issuer`**: the one URL the SDK is configured with. It must be https, or plain http to
  `localhost`, `127.0.0.1` or `[::1]` with `Environment::Development`. `Issuer::fromEnvironment()` reads
  `CLAVIA_ISSUER`.
- **`Clavia\Sdk\Discovery`**: the issuer's discovery document, with its `issuer` compared exactly. It is kept for its
  `max-age`, at most a day, in the PSR-16 cache you give it (in memory otherwise).
  - It takes a PSR-18 client, a PSR-17 request factory and stream factory, and optionally a cache, a PSR-20 clock and
    a PSR-3 logger.
  - Every call goes to the issuer's https endpoints and follows no redirect. Your client must not follow them
    either: Guzzle's `sendRequest()` doesn't, Symfony's `Psr18Client` needs `max_redirects: 0`.
- **`Clavia\Sdk\KeySet`** (`$discovery->keys()`): the issuer's public signing keys.
  - On an unknown `kid` they are fetched again at most once a minute, so a key Clavia has rotated in is found.
  - Keys held through an outage are used for a day at most.
- **`Clavia\Sdk\ReplayCache`**: where each DPoP proof is claimed once. It comes with:
  - `Redis\RedisReplayCache` (`ext-redis`) for production;
  - `InMemoryReplayCache::forDevelopment()`;
  - and `Testing\ReplayCacheContract`, the PHPUnit tests an application's own cache can run.

  A cache that cannot answer refuses the request.
- **`Clavia\Sdk\ClaviaError`**, the closed set of the SDK's errors, each with its `ErrorKind`. No message or log
  line carries a token, a secret or a proof. Failures at the issuer are logged by endpoint, problem and status.
- **`examples/api`**, a whole API on the SDK under PHP's built-in server, which the end-to-end tests drive against
  Clavia's stack.

[Unreleased]: https://github.com/clavia-auth/clavia-php/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/clavia-auth/clavia-php/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/clavia-auth/clavia-php/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/clavia-auth/clavia-php/releases/tag/v0.1.0
