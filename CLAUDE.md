# CLAUDE.md

Guidance for working in this repository: what it is for, the rules a change must keep, and how work
moves through the backlog.

This repository is the Clavia SDK for PHP: the Composer package `clavia-auth/clavia-php`, framework-free on
PSR-7, PSR-15, PSR-17 and PSR-18, for PHP applications and APIs that use
[Clavia](https://github.com/clavia-auth/clavia), an OAuth 2.1 / OpenID Connect authorization server. Its
JavaScript counterparts are [core](https://github.com/clavia-auth/clavia-js-core),
[Next.js](https://github.com/clavia-auth/clavia-js-next) and [Effect](https://github.com/clavia-auth/clavia-js-effect).

**Status: the core and `Clavia\Sdk\Api`.** The SDKs are designed in clavia#224 (`docs/design/sdks.md` in
clavia). This repository holds slices 9 to 11: the core and `Clavia\Sdk\Api` (#1, cut into #4 to #8),
`Clavia\Sdk\Application` (#2) and `Clavia\Sdk\Management` (#3). Here so far: the package and its toolchain (#4),
the core's issuer, discovery, keys and errors (#5), the API's token checks (#6) and their DPoP binding (#7), and
the example API with its end-to-end tests (#8), released as 0.1.0; then `Clavia\Sdk\Application`'s slices, and
`Clavia\Sdk\Management`, the generated client (#3); the rest follows in its own slices.

## Working agreements

- **Work goes through the backlog and pull requests.** Claude takes an issue, works on a branch, commits, pushes
  and opens a pull request, then merges it itself, squashed, once every required check is green, unless the
  maintainer said to wait for their review. Claude never approves, pushes to `main` or bypasses a ruleset
  (`--admin`); a design's pull request is the maintainer's to merge, and a release tag waits for their go. The
  steps are skills in `.claude/skills/`: `ticket-pick`, `ticket-work`, `ticket-review`, `ticket-triage`,
  `ticket-design`, `ticket-release`; `CONTRIBUTING.md` describes the board they move issues on.
- **No attribution trailer or signature** in commit messages or pull request bodies.
- The design in clavia's `docs/design/sdks.md` is the source of truth for the public surface; a change to it
  goes through that document first.
- **`composer check` is green before anything is proposed.**

## What it covers

Three namespaces in one package (`sdks.md` §2, _Packages (PHP)_):

- **`Clavia\Sdk\Api`**: access token checks for an API, a PSR-15 middleware: JWT access tokens (RFC 9068),
  opaque ones by introspection (RFC 7662), the DPoP binding (RFC 9449 §7), RFC 6750 and RFC 9470 challenges, and
  the protected resource metadata (RFC 9728).
- **`Clavia\Sdk\Application`**: sign-in for a server-rendered application: the authorization code flow with PKCE,
  pushed authorization requests (RFC 9126), the session on the server with refresh serialised, RP-initiated and
  back-channel logout, step-up, opt-in DPoP (RFC 9449) with a key per session, and `send()` to call an API.
- **`Clavia\Sdk\Management`**: a Management API client generated from clavia's `docs/openapi/management-api.yaml`.
- Under all three, the core: the issuer's discovery and keys, and errors as a closed set.

## Layout

- `src/` is `Clavia\Sdk\` (PSR-4); `test/` is `Clavia\Sdk\Test\`. `test/Unit` runs everywhere, with no network and
  no service; its fakes (a scripted PSR-18 client, a clock, caches, a logger) are in `test/Unit/Fake`.
- The core is `Clavia\Sdk\` itself: `Issuer`, `Discovery`, `KeySet`, and the errors (`ClaviaError`, `ErrorKind`).
  `src/Internal` is the SDK's own (`@psalm-internal Clavia\Sdk`), not public surface: every call to the issuer goes
  through `Internal\IssuerHttp`, every signed token the SDK reads through `Internal\Jws`, every DPoP proof through
  `Internal\DpopProof`. The proofs the SDK signs are `Application\DpopKey`'s own code on `ext-openssl` (ES256, the DER
  signature as JOSE's `r ‖ s`), never the JOSE library's builder; the nonces servers ask for are kept in
  `Internal\DpopNonces`, by origin. Both read `Ed25519` and the deprecated `EdDSA` (RFC 9864), the latter through
  `Internal\PolymorphicEdDsa`, a verify-only alias over the library's `Ed25519`: no deprecated library class is used,
  and Psalm suppresses nothing.
- `examples/api` is an API on the SDK alone, and `examples/app` a server-rendered application signing people in
  (`Routes`, `RequireSession`, the Redis stores), both under PHP's built-in server; `test/E2e` drives them against
  Clavia's end-to-end stack over HTTP, the application through Clavia's own pages with a cookie jar, not a browser
  (`composer test-e2e`, test/E2e/README.md), which `.github/workflows/e2e.yml` starts from the release
  `composer.json` states (`extra.clavia.release`) and from `edge`, with `test/E2e/compose.override.yaml` merged in
  for back-channel logout. PHPCS and Psalm cover `examples` and `generator` too.
- `conformance/` runs the OpenID Foundation relying-party plans (Basic RP, Config RP, Back-Channel RP logout) against
  `examples/app`, with the suite as the issuer, compared module by module with `conformance/baseline.json`
  (`conformance/run.sh`, conformance/README.md); `.github/workflows/conformance.yml` runs it nightly. Its harness is
  `Clavia\Sdk\Conformance\` (autoload-dev), covered by PHPCS, Psalm and the header test like `examples`.
- `src/Redis` holds the adapters on `ext-redis` (the replay cache, the session and attempt stores; Redis 7.0 or
  later, not a Cluster); `src/Testing` the contracts published for an application's own
  adapters (`ReplayCacheContract`, `SessionStoreContract`, `AttemptStoreContract`), which the SDK's own run too.
  `test/Redis` runs them against a real Redis at `CLAVIA_TEST_REDIS` (`composer test-redis`; CI starts a Redis
  service): `composer check` needs no service.
- `src/Application` is `Clavia\Sdk\Application`, sign-in (#2, cut into #25 and #18 to #23; DPoP and `send()`, #24):
  `Authentication`, `Routes`, `RequireSession`, its values, handles, sealing (`SessionKeys`, `Internal\Sealing`) and
  the store ports with their in-memory adapters. Its tests are in `test/Unit/Application`, against `FakeProvider`, a
  provider behind a PSR-18 client that checks proofs as Clavia does.
- `src/Api` is `Clavia\Sdk\Api`: `Verifier`, `RequireAccessToken`, `ProtectedResourceMetadata`, `TokenRefused`; its
  tests are in `test/Unit/Api`, with `Tokens`, which signs tokens with keys the tests hold.
- `src/Management` is `Clavia\Sdk\Management` (#3). `ManagementClient`, `Schemas` and `Operations/*` are generated:
  never edit them, run `composer contract`. The generator is `generator/` (`Clavia\Sdk\Generator`, dev only, its YAML
  read by `symfony/yaml`, a dev dependency), from `contract/management-api.yaml`, the document of the release
  `composer.json` states (`composer contract -- --fetch` downloads it). `ClientCredentials`, `ManagementError`,
  `ProblemDetail`, `Binary` and `Internal\ManagementHttp` are written by hand. `test/Unit/Generator/ContractTest.php`
  fails `composer check` when the client and the document part; CI's `contract` job when the document and the
  release's do. Neither `generator/` nor `contract/` is in the package.
- `.docheader` is the header every PHP file starts with (`test/Unit/LicenseHeaderTest.php`, over `src`, `test`,
  `examples` and `generator`; the generator writes it too).
- `.github/workflows/ci.yml` runs `composer check` on PHP 8.4 and 8.5 with the highest dependencies the ranges
  allow, and the tests with the lowest; `release.yml` turns a tag into a GitHub release once it is checked (Packagist
  reads the tag itself); `board.yml` and `claude.yml` are the backlog's.

## Rules

- **Standards only.** OpenID Connect Core and Discovery, RFC 9126 (PAR), RFC 9449 (DPoP), RFC 9068 (JWT access
  tokens), RFC 7662 (introspection), RFC 9470 (step-up), RFC 9728, Back-Channel Logout 1.0. The SDK configures
  itself from the issuer and works with any conformant server; cite the section a non-obvious decision follows.
- **PSR interfaces only at the edges**: PSR-7 and PSR-17 for messages, PSR-15 for middleware and handlers, PSR-18
  for outbound HTTP, PSR-16 for caches, PSR-20 for the clock, PSR-3 for logs. No concrete HTTP client, message
  implementation or framework in `src/`: those are dev dependencies and suggestions.
- **Our own protocol code, small** (`sdks.md` §2, _Protocol layer (PHP)_): `web-token/jwt-library` verifies
  signatures and reads JWKs, nothing more. A key is used only with its own algorithm, never the header's.
- **Dependencies arrive with the code that needs them**, as ranges, never pinned; CI tests the lowest and the
  highest of each.
- **Server-side only, every outbound call to the issuer's endpoints**, over https (plain http to loopback only,
  for development), following no redirect.
- **Clavia's security invariants hold on the client side too**: PKCE (S256) always; issuers, audiences and
  redirect URIs compared exactly; `aud` before any scope; a refresh token presented once; a DPoP proof's `htu`
  from the configured URL, never `Host`.
- **Nothing secret leaves**: no token, secret, code or proof in an exception message or a log line; a provider's
  error text never reaches a page. Errors are logged by kind and code.
- **Statuses and methods are named**: `Fig\Http\Message\StatusCodeInterface::STATUS_UNAUTHORIZED`, never `401`, and
  `RequestMethodInterface::METHOD_POST`, never `'POST'`, in `src/` and the tests alike.
- **PHP's functions are imported** with `use function`, in a block of their own below the class imports (PSR-12
  §3), and called unqualified.
- **PHP 8.4 and later**, `declare(strict_types=1)`, PSR-12 at 120 columns, Psalm level 1 with no baseline. Value
  objects are `readonly`, built by named constructors that refuse an invalid value.
- **Versions of its own.** `clavia-auth/clavia-php` follows Semantic Versioning apart from Clavia and the other SDKs
  (`sdks.md` §2, _Versions_); each release states the oldest Clavia release it is tested against. Released when a
  slice an application needs is merged, or when its issues of a milestone are closed (**ticket-release**); a
  milestone names a Clavia release, not this package's version.
- Document every public class, with an example; a breaking change is a minor version before 1.0, a major one
  after, and `CHANGELOG.md` says what to do.

## Definition of done

1. The behaviour is covered by tests, including the refusals.
2. `composer check` is green.
3. Public classes are documented, and `CHANGELOG.md` says what changed under `[Unreleased]`.
4. This file is updated when a rule, the layout or the scope changes.
