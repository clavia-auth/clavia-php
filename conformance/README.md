# OpenID Foundation relying-party conformance

`Clavia\Sdk\Application` is run as the relying party against the
[OpenID Foundation conformance suite](https://gitlab.com/openid/conformance-suite) (release `v5.1.36`, the one
clavia's own `conformance/` and `@clavia-auth/core`'s pin), which plays the issuer. Three plans:

- **Basic RP**: `oidcc-client-basic-certification-test-plan[client_registration=static_client][request_type=plain_http_request]`;
- **Config RP**: `oidcc-client-config-certification-test-plan`, client secret basic, default response mode;
- **Back-Channel RP logout**: `oidcc-client-back-channel-logout-rp-basic`, the same variants.

Each module hands the relying party something, a good ID token or a bad one, and checks what it does with it. A
module that sends something the relying party must refuse passes when the relying party stops there: it waits five
seconds (`waitTimeoutSeconds`) for a call that must not come.

## How it runs

`conformance/run.sh`, which the nightly workflow runs too:

1. **The suite:** built at its release, then started: `conformance/compose.yaml`, with the suite's server, its
   database, a TLS front with a certificate made for the run, and a Redis.
2. **The relying party:** the example application of [`examples/app`](../examples/app), as it is, under PHP's
   built-in server, configured by its README's variables: the issuer every module is
   (`https://suite.clavia.test/test/a/clavia-php/`), the client the suite is given, its sessions, attempts and logout
   tokens in the Redis. It runs in production, at `https://rp.clavia.test:19444`: the suite's front terminates TLS
   for it, as a web server does in front of PHP. The suite posts its logout tokens there.
3. **The harness:** `conformance/Harness.php` (`Clavia\Sdk\Conformance\`, run by `conformance/run.php`) creates
   each plan, starts each module, and goes through what the module expects as a browser does, with a new cookie jar:
   - **the sign-in**, from `/auth/sign-in` to the suite's authorization endpoint (which answers at once, with no
     page), back to `/auth/callback`, then `/` to see who is signed in;
   - **a second sign-in** for a key rotation;
   - **for the logout plan**, the sign-out form's `POST /auth/sign-out`, then the suite's end-session endpoint, which
     posts a logout token to `/auth/backchannel-logout`.

   What the application logged in each module (its refusals, by reason and code) goes into the run's log.
4. **The comparison:** every module's outcome is compared with `baseline.json`, module by module and in both
   directions, as clavia's `compare.py` does. A worse outcome is a regression; a better one means the baseline is
   stale; any difference exits 1. An accepted failure is pinned to its reason (`{"result": "FAILED", "reason":
   "…"}`): the module must fail, and every failure the suite logs for it must carry that reason, so another failure
   of the same module is not hidden behind the accepted one. The comparison is `Comparison.php`, tested without the
   suite (`test/Unit/Conformance/ComparisonTest.php`); `--write-baseline` keeps a pinned reason while it still holds.

Nothing goes in `/etc/hosts`: the application and the harness reach both names on 127.0.0.1 (cURL's `CONNECT_TO`).
The front reaches the application on this machine (`host-gateway`); on Linux the application then listens on every
address (`CLAVIA_CONFORMANCE_RP_BIND=0.0.0.0`, as CI sets it). It needs Docker, OpenSSL, Git, PHP 8.4 or later with
`ext-redis` and the dev dependencies, and Maven with Java 17 (Docker builds the suite with them when Maven is
missing). The ports are `CLAVIA_CONFORMANCE_PORT` (the suite, 19443), `CLAVIA_CONFORMANCE_RP_PORT` (the application
over https, 19444), `CLAVIA_CONFORMANCE_APP_PORT` (the built-in server, 19480) and `CLAVIA_CONFORMANCE_REDIS_PORT`
(19379).

```bash
composer install
conformance/run.sh                    # exits 1 when an outcome differs from the baseline
conformance/run.sh --only config      # the plans whose name holds this, compared with nothing
conformance/run.sh --write-baseline   # record this run as the baseline
conformance/down.sh                   # stop the suite
```

The report is in `conformance/.work/report`: `results.json` (every outcome), `failures.json` (what the suite logged
for each failure), `report.md` (the differences), `run.log` (what the relying party did in each module),
`application.log` (the built-in server's output), and the suite's HTML export of each plan.

## Results (2026-11-30)

| Plan                   | Modules | Outcome                                                        |
| ---------------------- | ------- | -------------------------------------------------------------- |
| Basic RP               | 14      | 12 passed, 1 skipped, 1 not finished: #51                      |
| Config RP              | 6       | 4 passed, 1 skipped, 1 failed (accepted, as the core's)        |
| Back-Channel RP logout | 8       | 7 passed, but not for their own reason, 1 failed: #52          |

**What the SDK refuses, and passes for.** These modules hand it an ID token it must refuse, and it does, before
going on; the application logs "A sign-in was refused" with `provider_error` and answers its sign-in-failed page:

- an issuer that doesn't match (`invalid-iss`);
- no `sub` (`missing-sub`), or an `aud` that isn't the client (`invalid-aud`);
- no `iat` (`missing-iat`);
- a bad RS256 signature (`invalid-sig-rs256`);
- no `kid` when the issuer has several keys (`kid-absent-multiple-jwks`);
- a `nonce` that isn't the one sent (`nonce-invalid`);
- a userinfo `sub` that differs from the ID token's (`userinfo-invalid-sub`);
- a discovery document naming another issuer (`discovery-issuer-mismatch`).

**Skipped, by the suite's own rule:** `idtoken-sig-none`, in both Basic and Config. The suite hands over an
unsigned ID token (`alg: none`), the SDK refuses it, and the suite skips the module: "As clients are not required
to support unsigned (alg: none) id_tokens this is okay". The SDK never accepts an unsigned token (clavia's
`docs/design/sdks.md` §7).

**Key rotation.** Both `signing-key-rotation` modules pass. The second sign-in needs no wait, unlike the core's
harness: `examples/app` gives the SDK no PSR-16 cache, so every request fetches the keys afresh.

**Not finished: `oidcc-client-test-kid-absent-single-jwks` (Basic), clavia-auth/clavia-php#51.**

- **What the module checks:** the ID token's header has no `kid`, and the issuer's key set holds one key. OpenID
  Connect Core §10.1 asks for a `kid` only when the set has several keys, so the module expects the sign-in to go on.
- **What the SDK does:** it refuses the token (`provider_error`), as `docs/design/sdks.md` §7 says today: the key is
  picked by `kid`, and a key without one is dropped. The module then waits for a userinfo call that never comes,
  and never finishes; the harness stops it after a minute, and its outcome is `WAITING`.
- **The fix** changes the design first: an ID token without `kid` verified by the set's only key, when it has only
  one (`@clavia-auth/core` does, through oauth4webapi). #51 is that change; the baseline moves with it. Until then
  Basic RP does not pass in full.
- **Recorded as `WAITING`:** the module logs no failure to pin a reason to, and any other outcome is a difference.

**Failed, and accepted: `oidcc-client-test-discovery-jwks-uri-keys` (Config),** as for `@clavia-auth/core`.

- **What the module checks:** that the relying party fetches the keys from the `jwks_uri` discovery names, which it
  does. But the module ends the moment those keys are fetched, and records any later call as a failure ("Illegal
  test state change: FINISHED -> RUNNING").
- **Why the SDK makes a later call:** it fetches the keys while it checks the ID token, then asks userinfo for the
  person, as every sign-in does (`docs/design/sdks.md` §5.1). So the userinfo call lands after the module's end.
- **What it would take:** only a relying party that skips userinfo, or fetches the keys before any sign-in, passes
  this module. Neither is how the SDK signs a person in.
- **Pinned to its reason:** `{"result": "FAILED", "reason": "Illegal test state change: FINISHED -> RUNNING"}`, so
  the run fails if the module passes, or fails for any other reason.

**Back-Channel RP logout: one failure, and seven passes that prove little, clavia-auth/clavia-php#52.**

- **What happens:** while it checks a logout token, the SDK calls the issuer: discovery again (the suite sends it
  with `max-age=0`, so it is never kept), then the keys. But the suite posts the logout token synchronously, and
  answers nothing else for that test until the relying party has answered the POST. The discovery call waits until
  the application's HTTP client gives up (ten seconds), the SDK logs `issuer_unavailable`, and the logout is
  refused (`400`).
- **`oidcc-client-test-rp-backchannel-rpinitlogout` fails:** its good logout token is refused that way. Pinned to
  its reason, "backchannel_logout_uri returned an unexpected http status".
- **The seven others pass, but not for their own reason:** each hands over a bad token (`alg: none`, no event, a
  `nonce`, a wrong `alg`, `aud`, event or `iss`) and expects a `400`, which it gets, because the issuer could not
  be reached. The application's log shows it: "A back-channel logout was refused: issuer_unavailable". They are
  recorded as `PASSED`, which they are to the suite; once #52 is fixed they must still pass, each refused for what
  is wrong with its token (the unit tests of `Authentication::backChannelLogout()` cover each refusal today).
- **Clavia isn't affected:** it sends logout tokens from its scheduler, so this never deadlocks there.
- **The fix:** checking a logout token should need no call to the issuer once its keys are known, and the example a
  cache its processes share. #52 is that change (clavia-auth/clavia-js-core#49 for the core).

## Nightly, against the baseline

`.github/workflows/conformance.yml` runs the three plans every night, on manual dispatch, and on a pull request that
touches `conformance/`, `examples/app` or the workflow. A scheduled run that differs from the baseline opens one
issue labelled `conformance`, or comments on the one already open; a dispatched run or a pull request only fails.
The run's `conformance` artifact holds the report.

A module that now does better means the baseline is stale: update it in the change that improved it
(`conformance/run.sh --write-baseline`), and update this page's results.
