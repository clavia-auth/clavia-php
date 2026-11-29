# Changelog

All notable changes to this package are recorded here. It follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- The groundwork of `Clavia\Sdk\Application`, sign-in for server-rendered applications (#2). It isn't usable to sign
  in yet; the flows arrive in the next releases.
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

### Changed

- **A route's `acr` and `max_age` no longer apply to a client acting as itself.** That is a token whose `sub` is its
  `client_id` (RFC 9068 §2.2), now `Api\AccessToken::$machine`. Such a token has no person to step up, so it was
  refused with a challenge it could never meet. Clavia's own Management API already lets it through
  (clavia-auth/clavia#268). Its audience and scopes are still checked, and a token with no `sub` is still held to
  `Requirements::withAcr()` and `withMaxAge()`. An API that wants a person on a route checks `$token->sub !== null`.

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

[Unreleased]: https://github.com/clavia-auth/clavia-php/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/clavia-auth/clavia-php/releases/tag/v0.1.0
