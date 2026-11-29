# Changelog

All notable changes to this package are recorded here. It follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- The package, `clavia-auth/clavia-php`, for PHP 8.4 and later, with its toolchain: PHPCS, Psalm and PHPUnit, run
  by CI on PHP 8.4 and 8.5 (the tests with the lowest dependencies too), and a release workflow for tags.
- `Clavia\Sdk\Issuer`, the issuer the SDK is configured with: https, or plain http to `localhost`, `127.0.0.1` or
  `[::1]` in `Environment::Development` only; `Issuer::fromEnvironment()` reads `CLAVIA_ISSUER`.
- `Clavia\Sdk\Discovery`, the issuer's discovery document over PSR-18 and PSR-17: its `issuer` compared exactly,
  kept in a PSR-16 cache (or in memory) for its `Cache-Control: max-age`, at most a day, an hour without one.
- `Clavia\Sdk\KeySet`, the issuer's public signing keys by `kid`, fetched again after five minutes and on an unknown
  `kid` at most once a minute; encryption keys, symmetric keys and keys with a private member are dropped.
- Every call to the issuer goes to its https endpoints and follows no redirect; a `3xx`, another status than `200`
  or a body that is not the JSON expected is an `IssuerUnavailable`, logged by endpoint, problem and status (PSR-3).
- `Clavia\Sdk\ClaviaError`, the closed set of the SDK's errors, each with its `ErrorKind`.
- `Clavia\Sdk\Api\RequireAccessToken`, a PSR-15 middleware for an API, and `Verifier`, which it checks with: a
  `Bearer` token from the `Authorization` header only; a JWT (RFC 9068) verified with the issuer's key by `kid` and
  that key's own algorithm, `typ` `at+jwt`, `iss` exact, `aud` before any scope, `exp` with a leeway of 30 seconds
  (0 to 120); any other token by introspection (RFC 7662), `Introspection::asClient()`, kept only with
  `cachedFor()` (at most 60 seconds). The route's `Requirements`: scopes (`403 insufficient_scope`), `acr` values
  and a maximum age (`401 insufficient_user_authentication`, RFC 9470). A token bound to a key is refused as a
  bearer token. The token reaches the handler as the `AccessToken::class` attribute.
- `Clavia\Sdk\Api\TokenRefused`, each refusal with its `TokenRefusal`, rendering its own response: the status,
  `WWW-Authenticate` with `error`, `scope`, `acr_values`, `max_age` and `resource_metadata`, and `no-store`.
- `Clavia\Sdk\Api\ProtectedResourceMetadata`, a PSR-15 handler for `/.well-known/oauth-protected-resource`
  (RFC 9728), naming the DPoP algorithms accepted.
- The DPoP binding (RFC 9449 §7): `Authorization: DPoP` with exactly one `DPoP` proof, checked as Clavia checks its
  own: `typ` `dpop+jwt`, ES256, EdDSA or RS256 (2048 bits or more) with a key of that type and no private member,
  never PS256; `htm`; `htu` the API's configured URL with the request's path, normalised, never from `Host`; `iat`
  at most 60 seconds old and 5 ahead; `ath`; the key's thumbprint the token's `cnf.jkt` (or the introspection's).
  A bound token sent as `Bearer`, or an unbound one as `DPoP`, is `invalid_token`; a bad proof is
  `invalid_dpop_proof`; both challenge with `DPoP` and its `algs`. No credentials challenge both schemes.
- `Clavia\Sdk\ReplayCache`, the port each proof's `jti` is claimed in once per key, with
  `Redis\RedisReplayCache` (`ext-redis`, `SET NX EX`), `InMemoryReplayCache::forDevelopment()`, and
  `Testing\ReplayCacheContract`, the PHPUnit tests an application's own cache runs. A cache that cannot answer
  refuses the request (`503`).
- Dependencies: the PSR-7, PSR-15, PSR-16, PSR-17, PSR-18, PSR-20 and PSR-3 interfaces, `fig/http-message-util`,
  `web-token/jwt-library` (4.1.11 and later: older releases carry security advisories) for JWKs and signatures,
  and `ext-openssl`.

- `examples/api`, an API on the SDK alone under PHP's built-in server, and an end-to-end suite that drives it
  against Clavia's stack (`composer test-e2e`, `.github/workflows/e2e.yml`), from the release `composer.json` states
  (`extra.clavia.release`: 0.6.1, the oldest release tested against) and from `edge`. It accepts a JWT, an opaque
  token and a DPoP-bound one; it refuses each with its challenge: a revoked token, a replayed proof, a bound token
  as `Bearer`, another API's token, a tampered one, a missing scope, no credentials, and a person's one-factor
  token once the API requires a second factor.

### Changed

- `Api\Verifier` takes a `ReplayCache` after the API's URL: any client registered for DPoP gets bound tokens.
- `Discovery` takes a PSR-17 stream factory after the request factory: the SDK posts forms to the issuer
  (introspection, and later the token endpoint). Pass the same factory twice when it is both, as most are.

[Unreleased]: https://github.com/clavia-auth/clavia-php/commits/main
