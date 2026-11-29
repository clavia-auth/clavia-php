# End-to-end tests

`composer test-e2e` runs `test/E2e` against Clavia as it is deployed: the stack of clavia's
[`test/e2e`](https://github.com/clavia-auth/clavia/tree/main/test/e2e), started by its `up.sh` (Caddy with the
production Caddyfile and a test certificate, PHP-FPM, PostgreSQL, Redis, OpenFGA, Mailpit). Nothing is faked. CI
runs them against the release `composer.json` states (`extra.clavia.release`) and against `edge`
(`.github/workflows/e2e.yml`).

`ApiTest.php` starts the example API of [`examples/api`](../../examples/api) three times, as its own processes
under PHP's built-in server: for an API whose tokens are JWTs, for one whose tokens are opaque (checked by
introspection), and for one whose MFA policy becomes `required`. What it checks, as clavia-js-core's
`test/e2e/api.test.ts` does for its own example:

- **Accepted**: a JWT access token, verified by the API; an opaque one, by introspection; a DPoP-bound one, with its
  proof.
- **Refused, each with its challenge**:
  - the opaque token once revoked (`invalid_token`);
  - the DPoP proof replayed (`DPoP error="invalid_dpop_proof"`), and the bound token sent as `Bearer`
    (`DPoP error="invalid_token"`);
  - a token for another API, and a tampered one (`invalid_token`);
  - a scope the token lacks (`403 insufficient_scope`, naming it);
  - no credentials (a bare challenge, whose `resource_metadata` is served, RFC 9728);
  - a step-up: a person signs in with a password alone while the API asks no second factor, then the API's
    `mfa_policy` is set to `required`. Their token still reads, and is refused where the API asks for the
    multi-factor level (`insufficient_user_authentication` with `acr_values`, RFC 9470).

`AppTest.php` starts the example application of [`examples/app`](../../examples/app), as its own processes under
PHP's built-in server (each with `PHP_CLI_SERVER_WORKERS` workers, sessions in Redis), and drives it over HTTP
through Clavia's own pages: Guzzle with a cookie jar, as a browser without JavaScript (`Browser`, `ClaviaPages`),
as clavia's Behat suite does, not Playwright (the maintainer's decision on clavia-auth/clavia-php#2). What it
checks, as clavia-js-core's `test/e2e/sign-in.test.ts` and `back-channel-logout-and-step-up.test.ts` do for
its own example:

- **Sign-in**, through Clavia's login page, by a pushed request (only `client_id` and `request_uri` in the
  browser), and back signed in. The cookies are read from `Set-Cookie`: `clavia_tx` for ten minutes, then cleared;
  `clavia_session`, a 256-bit handle, `Path=/`, `HttpOnly`, `SameSite=Lax` (over plain http on this machine, so
  without `__Host-` and `Secure`, as the SDK sets them).
- **A refresh past an access token's lifetime**, against the real server. The test holds the session key, as the
  application does, and marks the session's access token expired in Redis: Clavia's token is untouched, and the
  refresh is real.
- **Twenty `accessToken()` calls at once across two processes** of one application (two built-in servers, the
  same client, Redis and session key): each takes the same new token, so one refresh was made; the session
  survives; and the refresh token family is still good afterwards (Clavia revokes all of it on a replay).
- **Sign-out at Clavia**: a sign-out from another origin is refused (`403`); the application's own form clears
  the session cookie and sends the browser to Clavia's end-session endpoint, which sends it back with the `state`
  it was given; the old cookie opens nothing, and a new sign-in asks for the password again.
- **Back-channel logout**: an operator ends the person's sessions through the Management API, Clavia posts a
  logout token to the application's back-channel logout URI, and its session ends.
- **Step-up**: a person signs in with a password alone to an application whose access token is for the example
  API, whose `mfa_policy` then becomes `required`. `/api` (behind `RequireSession`) calls the API's `/exports`,
  which refuses the one-factor token (`insufficient_user_authentication`); the application sends the browser to
  sign in again with the `acr_values` the API named; Clavia asks for the missing factor only, not the password,
  and the person sets up an authenticator app (the code computed by the test, RFC 6238). The new session replaces
  the old one, and the API answers `200`.
- **DPoP**, as clavia-js-core's `test/e2e/dpop.test.ts`: a client registered with `dpop_bound_access_tokens`, whose
  every token request Clavia refuses without a proof, signs in with `CLAVIA_DPOP=1`; its session holds its key, and
  its access token names the key's thumbprint (`cnf.jkt`). `/api` calls userinfo through `send()` with the bound
  token and a proof; the same token sent as `Bearer` is refused (`401`). Its access token marked expired, `/api`
  refreshes with a proof by the same key, and the new token is bound and refused as `Bearer` too.

`ManagementTest.php` drives `Clavia\Sdk\Management` against the stack, as clavia-js-core's
`test/e2e/management.test.ts` does: the generated client, with its own token by client credentials as the seeded
machine client, creates a user and lists it, and a second user with the same address (`409`), a body the document
does not describe (`400`, naming the field) and a user that does not exist (`404`) come back as `ManagementError`s.

The APIs, clients, people and roles are registered through the Management API, as the seeded machine client, under
names of this run, and removed at the end. Machine clients are granted from Clavia's shell
(`docker compose … exec php php bin/clavia clients:grant`), the only way a grant is written. People sign in
through Clavia's own login page, as a browser without JavaScript does (as clavia's own `SignInContext`).

**Back-channel logout** needs Clavia to reach the application over https. To Clavia's containers,
`app.clavia.test` is this machine ([`compose.override.yaml`](compose.override.yaml), merged into the stack by
`CLAVIA_E2E_COMPOSE_OVERRIDE`, which clavia's `up.sh` and `down.sh` read). PHP's built-in server speaks plain http
only, so [`https-front.php`](https-front.php) stands before it, as a web server terminating TLS does in production:
on every interface, with the stack's own certificate (`*.clavia.test`), passing the back-channel logout route alone.

## On your machine

Docker, [mkcert](https://github.com/FiloSottile/mkcert) and `ext-redis`, then clavia's stack, from a checkout of
clavia at the release under test, here beside this repository:

```bash
git clone --branch v0.6.1 --depth 1 https://github.com/clavia-auth/clavia.git
export CLAVIA_E2E_COMPOSE_OVERRIDE="$PWD/test/E2e/compose.override.yaml"   # read by up.sh and down.sh
CLAVIA_E2E_IMAGE=ghcr.io/clavia-auth/clavia:0.6.1 clavia/test/e2e/up.sh
docker run -d --rm --name clavia-php-e2e-redis -p 16379:6379 redis:7-alpine
CLAVIA_TEST_REDIS=127.0.0.1:16379 composer test-e2e
docker stop clavia-php-e2e-redis && clavia/test/e2e/down.sh
```

The tests call the stack's names (`auth.clavia.test`, `management.clavia.test`) as they are, over a connection to
wherever Caddy is published, and trust the stack's own CA only: no `/etc/hosts` entry is needed. The example API
does the same (`CLAVIA_EXAMPLE_CONNECT_TO`, `CLAVIA_EXAMPLE_CA`). What they read, with its default:

| Variable                | Default                       | What                                                   |
| ----------------------- | ----------------------------- | ------------------------------------------------------ |
| `CLAVIA_E2E_WORK`       | `clavia/test/e2e/.work`       | what `up.sh` leaves: the CA and the seed output        |
| `CLAVIA_E2E_ADDRESS`    | `127.0.0.1`                   | where Caddy is published                               |
| `CLAVIA_E2E_HTTPS_PORT` | `443`                         | its https port: set it with `up.sh`'s own when moved   |
| `CLAVIA_E2E_CA`         | `$CLAVIA_E2E_WORK/rootCA.pem` | the CA of the stack's certificate                      |
| `CLAVIA_E2E_SEED`       | `$CLAVIA_E2E_WORK/seed.txt`   | `seed-dev`'s output, with the machine client           |
| `CLAVIA_TEST_REDIS`     | none: required                | `host:port` of the Redis the examples keep proofs and sessions in |

PHP's built-in server runs the examples afresh for each request, so a replayed proof is seen, and a session kept,
only through Redis: never point `CLAVIA_TEST_REDIS` at a Redis that holds anything worth keeping.

With Clavia's development stack already on ports 80 and 443, move this one:
`CLAVIA_E2E_HTTP_PORT=18080 CLAVIA_E2E_HTTPS_PORT=18443 clavia/test/e2e/up.sh`, then
`CLAVIA_E2E_HTTPS_PORT=18443 composer test-e2e`.

The stack is shared by the whole run and never wiped: each run makes what it needs under a name no other run uses.
