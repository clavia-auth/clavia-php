# clavia-auth/clavia-php

The Clavia SDK for PHP: access token checks for APIs, sign-in for server-rendered applications, and a
Management API client, framework-free on PSR-7, PSR-15, PSR-17 and PSR-18.

It speaks standards only (OpenID Connect, RFC 9068, RFC 9449, RFC 7662, RFC 9470, RFC 9728), configures itself
from the issuer's discovery document, and holds [Clavia](https://github.com/clavia-auth/clavia)'s security rules
on the client side.

> **Not released yet.** The package and its toolchain are in place; the code arrives in the slices of
> [#1](https://github.com/clavia-auth/clavia-php/issues/1) (`Clavia\Sdk\Api`),
> [#2](https://github.com/clavia-auth/clavia-php/issues/2) (`Clavia\Sdk\Application`) and
> [#3](https://github.com/clavia-auth/clavia-php/issues/3) (`Clavia\Sdk\Management`). The design is
> [`docs/design/sdks.md`](https://github.com/clavia-auth/clavia/blob/main/docs/design/sdks.md) in clavia.

## Requirements

- PHP 8.4 or later.
- A PSR-7 and PSR-17 implementation and a PSR-18 client of your choice.

## Installation

```bash
composer require clavia-auth/clavia-php
```

## The other SDKs

[`@clavia-auth/core`](https://github.com/clavia-auth/clavia-js-core),
[`@clavia-auth/next`](https://github.com/clavia-auth/clavia-js-next) and
[`@clavia-auth/effect`](https://github.com/clavia-auth/clavia-js-effect) for JavaScript, and
[`clavia-auth/authzen`](https://github.com/clavia-auth/authzen-php) for AuthZEN decisions in PHP.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report a vulnerability privately, never in a public issue:
[SECURITY.md](SECURITY.md).

## Licence

BSD 3-Clause; see [LICENSE](LICENSE).
