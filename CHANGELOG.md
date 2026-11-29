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
- Dependencies: the PSR-7, PSR-16, PSR-17, PSR-18, PSR-20 and PSR-3 interfaces, `fig/http-message-util`, and
  `web-token/jwt-library` for JWKs.

[Unreleased]: https://github.com/clavia-auth/clavia-php/commits/main
