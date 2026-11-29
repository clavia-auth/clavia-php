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

The APIs, clients, person and role are registered through the Management API, as the seeded machine client, under
names of this run, and removed at the end. Machine clients are granted from Clavia's shell
(`docker compose … exec php php bin/clavia clients:grant`), the only way a grant is written. The person signs in
through Clavia's own login page, as a browser without JavaScript does (as clavia's own `SignInContext`).

## On your machine

Docker, [mkcert](https://github.com/FiloSottile/mkcert) and `ext-redis`, then clavia's stack, from a checkout of
clavia at the release under test, here beside this repository:

```bash
git clone --branch v0.6.1 --depth 1 https://github.com/clavia-auth/clavia.git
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
| `CLAVIA_TEST_REDIS`     | none: required                | `host:port` of the Redis the example API keeps proofs in |

PHP's built-in server runs the example afresh for each request, so a replayed proof is seen only through Redis:
never point `CLAVIA_TEST_REDIS` at a Redis that holds anything worth keeping.

With Clavia's development stack already on ports 80 and 443, move this one:
`CLAVIA_E2E_HTTP_PORT=18080 CLAVIA_E2E_HTTPS_PORT=18443 clavia/test/e2e/up.sh`, then
`CLAVIA_E2E_HTTPS_PORT=18443 composer test-e2e`.

The stack is shared by the whole run and never wiped: each run makes what it needs under a name no other run uses.
