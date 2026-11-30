# An application on `clavia-auth/clavia-php`

A server-rendered application signing people in with Clavia through `Clavia\Sdk\Application`, on PHP's built-in
server and no framework: sessions in Redis (`Clavia\Sdk\Redis`), Guzzle as the PSR-18 client, Nyholm's PSR-7 and
PSR-17 implementation. All of it is in [`index.php`](index.php), and a small PSR-16 cache in Redis,
[`RedisCache.php`](RedisCache.php).

| Route        | What                                                                                                    |
| ------------ | ------------------------------------------------------------------------------------------------------- |
| `GET /`      | Who is signed in, from `session()`, with a sign-in link or a sign-out form                              |
| `GET /token` | The session's access token from `accessToken()`, refreshed first when it is due, as a fingerprint only: the token stays on the server |
| `GET /api`   | Behind `RequireSession`: calls `CLAVIA_EXAMPLE_API` with the session's access token, through `send()` (`Bearer`, or `DPoP` with a proof). An API that asks for a stronger sign-in (RFC 9470, `StepUpRequired`) sends the person to sign in again at that level, and back here |
| `/auth/*`    | `Routes`: sign-in, the callback, sign-out (`POST`) and back-channel logout                              |

The example isn't published: the end-to-end tests drive it ([`test/E2e`](../../test/E2e)).

## Run it

Register a confidential client at Clavia for it (`POST /api/v1/clients`):

- grant types `authorization_code` and `refresh_token`, authentication `client_secret_basic`;
- redirect URI `http://localhost:3000/auth/callback`, and post-logout redirect URI `http://localhost:3000/`;
- a connection its people sign in through.

Then, from this repository, with the dev dependencies installed, `ext-redis` and a Redis:

```bash
CLAVIA_ISSUER=https://auth.example.com \
CLAVIA_CLIENT_ID=… CLAVIA_CLIENT_SECRET=… \
CLAVIA_APP_URL=http://localhost:3000 \
CLAVIA_SESSION_KEY="$(php -r 'require "vendor/autoload.php"; echo Clavia\Sdk\Application\SessionKeys::generate();')" \
CLAVIA_ENVIRONMENT=development \
CLAVIA_EXAMPLE_REDIS=127.0.0.1:6379 \
PHP_CLI_SERVER_WORKERS=4 \
php -S 127.0.0.1:3000 examples/app/index.php
```

Then open <http://localhost:3000>.

Back-channel logout needs the issuer to reach the application over https, which PHP's built-in server does not
speak: in production the web server in front of the application terminates TLS. Register
`https://<the application's host>/auth/backchannel-logout` as the client's back-channel logout URI, with
`backchannel_logout_session_required`. The end-to-end tests put a small https front before it
([`test/E2e/https-front.php`](../../test/E2e/https-front.php)).

| Variable                                         | What                                                                                 |
| ------------------------------------------------ | ------------------------------------------------------------------------------------ |
| `CLAVIA_ISSUER`                                  | The issuer: every endpoint comes from its discovery document                         |
| `CLAVIA_CLIENT_ID`, `CLAVIA_CLIENT_SECRET`       | The client's                                                                         |
| `CLAVIA_APP_URL`                                 | The application's origin; plain http only on this machine, in development            |
| `CLAVIA_SESSION_KEY`                             | 32 bytes, base64url; several, separated by commas, rotate them (the first seals)     |
| `CLAVIA_ENVIRONMENT`                             | `development` to serve over plain http on this machine; production (https) otherwise |
| `CLAVIA_EXAMPLE_REDIS`                           | `host:port` of the Redis sessions, sign-in attempts, logout tokens and the issuer's keys are kept in, shared by every process |
| `CLAVIA_AUDIENCE`                                | The one API the session's access token is for, if any                                |
| `CLAVIA_SCOPES`                                  | What to ask for, space-separated; `openid profile email` by default                  |
| `CLAVIA_EXAMPLE_API`                             | The URL `/api` calls with the session's access token                                 |
| `CLAVIA_DPOP`                                    | `1` for DPoP: a client registered with `dpop_bound_access_tokens` needs it           |
| `CLAVIA_ID_TOKEN_SIGNING_ALG`                    | The client's registered `id_token_signed_response_alg`; `RS256` by default           |
| `CLAVIA_EXAMPLE_CONNECT_TO`, `CLAVIA_EXAMPLE_CA` | For the end-to-end tests: Clavia's names reached at `address:port`, trusting this CA |

PHP's built-in server runs `index.php` afresh for each request, in as many processes as `PHP_CLI_SERVER_WORKERS`
says: everything a request leaves for the next is in Redis, and a refresh is serialised across processes by the
session store's lock, so a refresh token is presented once however many requests find it due. The SDK's PSR-16 cache is
in Redis too, so the issuer's discovery document and keys are fetched once for every process. A back-channel logout
needs it: the token is checked against the keys a sign-in read, without calling an issuer that may answer nothing else
until the logout is answered (the OpenID Foundation's suite does). An application passes its own PSR-16 cache, shared
by its processes (Symfony's or Laminas' over Redis or APCu); `RedisCache` is only enough for this example.
