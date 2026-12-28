# authz-agent service

The authorization agent as one Go service: the embedded Rego policies and the OPA library behind a Fiber server from
the Qubership core libraries, with the loops that feed the policies in the same process. This is the design recorded
in ADR 0080 under `docs/decisions`.

## What the service contains

- `internal/engine`: compiles the embedded policies (`policies/`), keeps the data documents in an in-memory store,
  and evaluates decisions.
- `internal/authn`: the trusted providers. At start it fetches every provider's signing keys, through OIDC discovery
  or from a `jwksUri`, and publishes them as `data.authn`, indexed by key id and by provider; it reloads the file
  when it changes, and its outcome drives `/health` under the bootstrap rules: strict mode wants every provider,
  permissive mode wants one, and a provider marked `required` has to be there in either.
- `internal/pull`: the policies and PIPs. Every interval it fetches the v3 configuration of the policy source with
  the agent's token, converts it to the simplified model, and publishes `data.policies` and `data.pips`. The first
  successful load makes the service ready.
- `internal/token/m2m`: the agent's own token, obtained from the identity provider with client credentials and refreshed
  before it expires, or read from a file another party keeps current. It is sent to the policy source and published
  as `data.m2m.bearerToken` for the PIP calls.
- `internal/legacy`: the routes of the legacy check API. Each route's body and headers become the
  input of the `authorize` decision, and the decision becomes the response shape of that route.
- `internal/server`: the routes, on two listeners. The public surface carries the nine check routes,
  `GET /api-version`, `/health`, and `404 {"message":"not found"}` for every other path. The internal surface
  carries `/health`, `/ready`, `/api-version`, and `/prometheus`. No route reads or writes a store document: only
  the loops in the process write the store.
- `main.go` and `config.go`: configuration from environment variables.

The chart assembles the agent Pod as this one container.

## Configuration

| Variable | Default | Required | Meaning |
| --- | --- | --- | --- |
| `LOG_LEVEL` | `info` | No | Level of the platform logger: `debug`, `info`, `warn`, `error`, or `fatal`. A non-empty `LOGGING_LEVEL_ROOT` takes precedence over it. The agent checks no other variable that the logger reads |
| `AUTHZ_PUBLIC_ADDR` | `0.0.0.0:8080` | No | Listen address of the public surface |
| `AUTHZ_HTTP_ADDR` | `0.0.0.0:8181` | No | Listen address of the internal surface: the probes, the metrics, and `/api-version` |
| `AUTHZ_TRUSTED_PROVIDERS_FILE` | `/etc/authz/trusted-providers.json` | No | The trusted providers; empty runs without them |
| `AUTHZ_JWKS_BOOTSTRAP_REQUIRED` | `true` | No | Strict mode: every provider has to bootstrap; `false` wants one |
| `AUTHZ_JWKS_HTTP_TIMEOUT` | `5` | No | Seconds per discovery or JWKS request, at least `1` |
| `AUTHZ_JWKS_HTTP_RETRIES` | `3` | No | Attempts per request, from `1` to `100` |
| `AUTHZ_TRUSTED_PROVIDERS_RELOAD_INTERVAL` | `30` | No | Seconds between checks of the file for a change; `0` never reloads |
| `AUTHZ_TENANT_MANAGER_URL` | empty | No | Base URL of tenant-manager. When discovery for a trusted provider fails, the agent looks up the last path segment of its issuer as a tenant display name and retries discovery under the realm name that tenant-manager returns. Empty disables the lookup, so a provider whose issuer ends in a tenant display name does not bootstrap, and its discovery failure ends with `if '<segment>' is a tenant display name, set AUTHZ_TENANT_MANAGER_URL to the address of tenant-manager so that the agent can look up its realm name`. The chart sets it from its `AUTHZ_TENANT_MANAGER_URL` value, `http://tenant-manager:8080` by default |
| `AUTHZ_PAP_CLIENT_SOURCE_URL` | empty | No | Base URL of the policy source; empty disables the pull |
| `AUTHZ_PAP_CLIENT_PULL_INTERVAL` | `30` | No | Seconds between pulls; `0` disables the pull |
| `AUTHZ_ENTITLEMENTS_URL` | empty | No | The entitlements PIP pinned by the deployment; empty adds none |
| `AUTHZ_ENTITLEMENTS_HTTP_TIMEOUT` | `5` | No | Seconds per call to the entitlements PIP, at least `1` |
| `AUTHZ_ENTITLEMENTS_HTTP_RETRIES` | `3` | No | An integer from `1` to `100` that has no effect: each call to the aggregator is one attempt |
| `M2M_AUTH_MODE` | `legacy` | No | `legacy`, `hybrid`, or `k8s`. Chooses the token that the agent sends ([ADR-0096](../../docs/decisions/20261105-authz-agent-adr-0096-token-the-agent-sends.md) R2); in `hybrid` the agent logs its choice at the start (R21) |
| `AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL` | empty | In `legacy`, and in `hybrid` while no file is present at `/var/run/secrets/tokens/netcracker/token` at the start | Token endpoint of the agent's client credentials token (ADR-0096 R20), a URL. Empty is the same as unset: while the Required condition holds, the start stops with a message that names `IDENTITY_PROVIDER_URL`, from which the chart builds it (R19), and says that a run without the chart sets it whole; otherwise the agent does not use it |
| `AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE` | `/etc/secret/username` | No | The file that holds the client id; empty takes the default. While the agent sends its client credentials token, a file that it cannot use stops the start (ADR-0096 R20) |
| `AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE` | `/etc/secret/password` | No | The file that holds the client secret; empty takes the default. While the agent sends its client credentials token, a file that it cannot use stops the start (ADR-0096 R20) |
| `AUTHZ_CLIENT_CREDENTIALS_RENEW_BEFORE_SECONDS` | `60` | No | Seconds before its expiry at which the client credentials token is renewed, at least `0`; the renewal comes no earlier than half the token's lifetime |

A variable set to the empty string switches its feature off where the table says so. An unset variable takes the
default, and so does an empty number, an empty listen address, an empty `AUTHZ_JWKS_BOOTSTRAP_REQUIRED`, an empty
`LOG_LEVEL`, and an empty `M2M_AUTH_MODE`.

A number is an integer in decimal digits with an optional sign. A number of seconds is at most `9223372036`, about 292
years, which is the longest duration Go holds. A listen address is `<host>:<port>`, where the host is empty, an IP
address, or a host name, and the port is from `0` to `65535`; `0` picks a free port. A URL is an `http` or `https` URL
with a host, a port from `1` to `65535` if it has one, and no user, query, or fragment, written in the characters a URL
allows without escaping, so a space is written as `%20`. `AUTHZ_JWKS_BOOTSTRAP_REQUIRED` is `true` or `false`. The
scheme of a URL, `AUTHZ_JWKS_BOOTSTRAP_REQUIRED`, `LOG_LEVEL`, and `M2M_AUTH_MODE` are read without regard to case.

The agent checks the variables in the table as
[ADR-0107](../../docs/decisions/20261125-authz-agent-adr-0107-agent-checks-its-own-settings.md) R2 states. As ADR-0107
R6 states, it also refuses a variable whose name begins with `AUTHZ_` in any case and is none of them, such as a setting
spelled in lower case; the variables of a Kubernetes Service and those of authz-policy-admin are exempt. A refusal stops
the start: the agent logs one line, at any log level, and exits with status 1 before it listens. The line names each
refused variable with the values it accepts. For a URL it names the rule the value breaks in place of the value, which
can hold a password, and states the URL form once at the end. For example:

```text
configuration: AUTHZ_PAP_CLIENT_PULL_INTERVAL="2s": expected an integer number of seconds from 0 to 9223372036
configuration: AUTHZ_PAP_CLIENT_SOURCE_URL has a query; each URL setting expects an http or https URL with a host, a port from 1 to 65535 if it has one, and no user, query, or fragment, in the characters RFC 3986 allows
configuration: authz_pap_client_pull_interval is set, but the agent has no setting of this name: expected AUTHZ_PAP_CLIENT_PULL_INTERVAL
```

A listen address can have that form and still fail to bind, for example when its host name does not resolve or its port
is in use. The agent then stops when it opens its listeners, which it does after the trusted providers' bootstrap has
ended, whatever its outcome. The line names the variable, at any log level:

```text
public listener on AUTHZ_PUBLIC_ADDR="0.0.0.0:8080": listen tcp 0.0.0.0:8080: bind: address already in use
```

The agent reads these files at fixed paths, and the deployment puts them there:

| Path | What |
| --- | --- |
| `/var/run/secrets/tokens/netcracker/token` | The token that the agent sends in `k8s`, and in `hybrid` when a file is present here at the start (ADR-0096 R2): the projected token for the audience `netcracker`, which the chart mounts here. The agent reads it again every 15 seconds (R22) |

The policy source is the only way policies reach the agent.

At the default level the service reports what it could not do: a policy that failed to evaluate or a document it
could not store. `debug` adds a line per decision, per rejected legacy request, per unmatched route and per policy
load. A decision that denies its caller is not reported at either level: it is the answer the policy gave.
Every line carries the request id under `request_id`, the same id the response carries in `X-Request-Id`.

`GET /health` is 200 with the counts of the last policy conversion once the trusted providers meet the bootstrap
rules, and 503 with the reason and its details until then. `GET /ready`, on the internal port, adds the policies:
503 with the reason `policies not loaded yet` and the same details until they have loaded once, 200
`{"status":"ready"}` after. A pull that fails later keeps the loaded policies and both verdicts. An empty
`AUTHZ_PAP_CLIENT_SOURCE_URL` or an `AUTHZ_PAP_CLIENT_PULL_INTERVAL` of `0` disables the pull, and `/ready` then
answers 200 as soon as the trusted providers meet the bootstrap rules, with no policies loaded.

## Limits

Operational timeouts and size limits defined as named constants in code:

| Limit | Value | Constant | Scope and behavior |
| --- | --- | --- | --- |
| Projected M2M token watch interval | `15s` | `DefaultWatchInterval` (`../../internal/token/m2m/m2m.go`) | Watch interval for re-reading `/var/run/secrets/tokens/netcracker/token` in `k8s` and `hybrid` modes <!-- ADR-0096 R22 --> |
| Client-credentials token HTTP timeout | `30s` | `tokenHTTPTimeout` (`../../internal/token/m2m/m2m.go`) | Maximum duration of one OAuth2 client-credentials token request when using client-credentials authentication |
| Client-credentials token response body size | `1 MiB` | `maxTokenResponseBytes` (`../../internal/token/m2m/m2m.go`) | Maximum response body size read from the OAuth2 client-credentials token endpoint |
| Client-credentials minimum renewal interval | `1s` | `minRenewalInterval` (`../../internal/token/m2m/m2m.go`) | Minimum wait between consecutive OAuth2 client-credentials token refreshes |
| Client-credentials initial retry backoff | `2s` | `initialBackoff` (`../../internal/token/m2m/m2m.go`) | Initial backoff delay after a failed OAuth2 client-credentials token fetch (doubling on subsequent failures) |
| Client-credentials maximum retry backoff | `5m` | `maxBackoff` (`../../internal/token/m2m/m2m.go`) | Maximum backoff delay between failed OAuth2 client-credentials token fetches |

## Running it

On a kind cluster:

```bash
make e2e           # cluster, images, test stand, charts, runtime suite, storage check
make parity        # the parity replay in its own namespace
```

Both suites gate the service in CI: the runtime suite in `Kind end-to-end`, the
parity replay in `Parity on kind`.
