# An API on `clavia-auth/clavia-php`

An API checking Clavia's access tokens with `Clavia\Sdk\Api`, on PHP's built-in server and no framework: Guzzle as
the PSR-18 client, Nyholm's PSR-7 and PSR-17 implementation. All of it is in one file, [`index.php`](index.php).

| Route                                      | Takes                                                          |
| ------------------------------------------ | -------------------------------------------------------------- |
| `GET /reports`                             | `read:reports`                                                 |
| `POST /reports`                            | `write:reports`                                                |
| `GET /exports`                             | `read:reports`, from a sign-in with a second factor (RFC 9470) |
| `GET /.well-known/oauth-protected-resource` | nothing: the RFC 9728 metadata every refusal names            |

Each route answers who the token acts for and how it was checked, never the token. The example isn't published:
the end-to-end tests drive it ([`test/E2e`](../../test/E2e)).

## Run it

Register the API at Clavia (`POST /api/v1/resource-servers`, with the permissions `read:reports` and
`write:reports`), and a machine client to call it. Grant the client on it from Clavia's shell:
`clavia clients:grant <client_id> --audience <identifier> --scope "read:reports"`. Then, from this repository,
with the dev dependencies installed:

```bash
CLAVIA_ISSUER=https://auth.example.com \
CLAVIA_API_AUDIENCE=https://reports.example.com \
CLAVIA_API_URL=http://127.0.0.1:3001 \
CLAVIA_ENVIRONMENT=development \
CLAVIA_API_CLIENT_ID=… CLAVIA_API_CLIENT_SECRET=… \
CLAVIA_EXAMPLE_REDIS=127.0.0.1:6379 \
php -S 127.0.0.1:3001 examples/api/index.php
```

| Variable                                           | What                                                                                      |
| -------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| `CLAVIA_ISSUER`                                    | The issuer                                                                                |
| `CLAVIA_API_AUDIENCE`                              | The API's identifier at Clavia: a token for another API is refused                        |
| `CLAVIA_API_URL`                                   | Where callers reach the API: what a DPoP proof must name                                  |
| `CLAVIA_ENVIRONMENT`                               | `development` to serve over plain http on this machine; production (https) otherwise      |
| `CLAVIA_API_CLIENT_ID`, `CLAVIA_API_CLIENT_SECRET` | Optional: a client with a secret, to introspect opaque tokens (Clavia's default)          |
| `CLAVIA_EXAMPLE_REDIS`                             | `host:port` of the Redis DPoP proofs are remembered in. Without it, in memory: under PHP's built-in server that lasts one request, so a replayed proof is not seen |
| `CLAVIA_EXAMPLE_CONNECT_TO`, `CLAVIA_EXAMPLE_CA`   | For the end-to-end tests: Clavia's names reached at `address:port`, trusting this CA      |

The example gives the SDK no PSR-16 cache, so it fetches the issuer's discovery document and keys on each request.
An application gives it a cache its processes share (Redis, APCu), and the issuer is asked once.
