# authz-agent service

The authorization agent as one Go service: the policies of each tenant, evaluated by the OPA library, behind a Fiber
server from the Qubership core libraries, with the loops that load the policies and the signing keys in the same
process. This is the design recorded in ADR 0080 under `docs/decisions`.

## What the service contains

- `tokens.go`: the check of the tokens. It reads the provider files at start, loads the signing keys of the providers
  they name, and decides when the agent is ready. The packages under `internal/token` at the module root load the keys,
  verify a token, and hold the namespaces that a Kubernetes token may come from.
- `internal/pull`: the policies and PIPs. Every interval it fetches the v3 configuration of the policy source with
  the agent's token and builds each tenant's policies from it.
- `internal/snapshot`: the decisions of the check routes. It generates one Rego module for each tenant from that
  tenant's part of the configuration, compiles it, and publishes it for that tenant alone, so a tenant whose module
  fails keeps its previous snapshot while the others are published.
- `internal/m2m`: the agent's own token, obtained from the identity provider with client credentials and refreshed
  before it expires, or read from a file another party keeps current. The pull and the PIP calls send it. Without a
  current token, before the first one or once it expired after failed refreshes, neither the pull nor a PIP call is
  made.
- `internal/legacy`: the routes of the legacy check API: the request body and headers each route accepts, and the
  response shape it answers with.
- `internal/server`: the routes, on two listeners, and the checks that a request passes before a policy is evaluated.
  The public surface carries the nine check routes, `GET /api-version`, `/health`, and `404 {"message":"not found"}` for
  every other path. The internal surface carries `/health`, `/ready`, `/api-version`, and `/prometheus`.
- `main.go` and `config.go`: configuration from environment variables.

The chart assembles the agent Pod as this one container.

## Configuration

| Variable | Default | Required | Meaning |
| --- | --- | --- | --- |
| `LOG_LEVEL` | `info` | No | Level of the platform logger: `debug`, `info`, `warn`, `error`, or `fatal`. A non-empty `LOGGING_LEVEL_ROOT` takes precedence over it. The agent checks no other variable that the logger reads |
| `AUTHZ_PUBLIC_ADDR` | `0.0.0.0:8080` | No | Listen address of the public surface. The chart sets it to this address and refuses a values key of this name |
| `AUTHZ_HTTP_ADDR` | `0.0.0.0:8181` | No | Listen address of the internal surface: the probes, the metrics, and `/api-version`. The chart sets it to this address and refuses a values key of this name |
| `POD_NAMESPACE` | empty | While a provider file holds the provider `kubernetes` | Kubernetes namespace that the agent runs in, whose service account tokens it accepts from that provider ([The tokens the agent accepts](#the-tokens-the-agent-accepts)). Empty fits a run outside Kubernetes, without that provider; with it, an empty value stops the start. The chart sets it to the namespace of the Pod and refuses a values key of this name |
| `AUTHZ_TENANT_MANAGER_URL` | empty | No | Base URL of tenant-manager, which resolves `AUTHZ_DEFAULT_TENANT` to the ID of that tenant. The lookup carries the token that `M2M_AUTH_MODE` chooses, and `/ready` answers 503 until it succeeds. Empty disables the lookup, and the agent then uses the display name as the ID. The chart sets it from its `AUTHZ_TENANT_MANAGER_URL` value, `http://tenant-manager:8080` by default |
| `AUTHZ_PAP_CLIENT_SOURCE_URL` | empty | No | Base URL of the policy source; empty disables the pull |
| `AUTHZ_PAP_CLIENT_PULL_INTERVAL` | `30` | No | Seconds between pulls; `0` disables the pull |
| `AUTHZ_DEFAULT_TENANT` | `default` | No | Display name of the tenant a check request is decided in when neither the `tenant-id` claim of a user in `Incoming-Token`, the `tenant_id` parameter, nor the `Tenant` header names one ([The tenant of a request](#the-tenant-of-a-request)); resolved to the tenant ID through `AUTHZ_TENANT_MANAGER_URL`. Any name is accepted, such as `North West`. White space around it is ignored, and an empty name stops the start |
| `AUTHZ_PIP_TIMEOUT` | `2` | No | Seconds a policy waits for one call of a PIP, at least `1`; a call that takes longer is a failed PIP, as is a response whose status is other than 200 ([Status codes and redirects of a PIP](#status-codes-and-redirects-of-a-pip)), whose body exceeds the limit of a PIP response or would take the answers of the decision request past their memory limit ([Limits](#limits)), or whose body is not empty and is not one JSON value, such as an HTML page or truncated JSON. A request may wait for several calls in turn: [How long a request waits for a PIP](#how-long-a-request-waits-for-a-pip) |
| `AUTHZ_ENTITLEMENTS_URL` | empty | No | Base URL of the entitlements service, which a condition on `subject.entitledResources` calls with a GET of `/api/v3/user-entitlements/user/<subject id>` and the tenant of the decision in the `Tenant` header, once per decision request, within `AUTHZ_PIP_TIMEOUT` and without retries. The agent calls the service for a user alone: for a service and for an anonymous subject a rule with such a condition does not apply, whether or not the URL is set. Empty makes the condition's operand fail for a user, and the item is denied; the `debug` line of the decision gives the reason `PIP resolution failed: subject.entitledResources` |
| `M2M_AUTH_MODE` | `legacy` | No | `legacy`, `hybrid`, or `k8s`. Chooses the token that the agent sends ([ADR-0096](../../docs/decisions/20261105-authz-agent-adr-0096-token-the-agent-sends.md) R2); in `hybrid` the agent logs its choice at the start (R21) |
| `AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL` | empty | In `legacy`, and in `hybrid` while no file is present at `/var/run/secrets/tokens/netcracker/token` at the start | Token endpoint of the agent's client credentials token (ADR-0096 R20), a URL. Empty is the same as unset: while the Required condition holds, the start stops with a message that names `IDENTITY_PROVIDER_URL`, from which the chart builds it (R19), and says that a run without the chart sets it whole; otherwise the agent does not use it. The agent follows no redirect from this endpoint: a 3xx response fails the token request, retries with backoff, and logs `m2m token: fetch failed: POST <url>: HTTP <code> to "<target>": redirects are not followed, so set AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL to the address that answers; retrying in <delay>` (or `without a Location` when no `Location` header is sent). Set `AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL` to the URL that returns the token without a redirect |
| `AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE` | `/etc/secret/username` | No | The file that holds the client id; empty takes the default. While the agent sends its client credentials token, a file that it cannot use stops the start (ADR-0096 R20) |
| `AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE` | `/etc/secret/password` | No | The file that holds the client secret; empty takes the default. While the agent sends its client credentials token, a file that it cannot use stops the start (ADR-0096 R20) |
| `AUTHZ_CLIENT_CREDENTIALS_RENEW_BEFORE_SECONDS` | `60` | No | Seconds before its expiry at which the client credentials token is renewed, at least `0`; the renewal comes no earlier than half the token's lifetime and no later than a tenth of it before the expiry. With a smaller value, `0` included, a token that lives 300 seconds is renewed 30 seconds before its expiry. A renewal that takes longer than the time left leaves the agent without a token until it completes |

A variable set to the empty string switches its feature off where the table says so. An unset variable takes the
default, and so does an empty number, an empty listen address, an empty `LOG_LEVEL`, and an empty `M2M_AUTH_MODE`.

A number is an integer in decimal digits with an optional sign. A number of seconds is at most `9223372036`, about 292
years, which is the longest duration Go holds. A listen address is `<host>:<port>`, where the host is empty, an IP
address, or a host name, and the port is from `0` to `65535`; `0` picks a free port. A URL is an `http` or `https` URL
with a host, a port from `1` to `65535` if it has one, and no user, query, or fragment, written in the characters a URL
allows without escaping, so a space is written as `%20`. A namespace is up to 63 lower-case letters, digits, and
hyphens, with a letter or a digit at each end. The scheme of a URL, `LOG_LEVEL`, and `M2M_AUTH_MODE` are read without
regard to case.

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
is in use. The agent then stops when it opens its listeners. The line names the variable, at any log level:

```text
public listener on AUTHZ_PUBLIC_ADDR="0.0.0.0:8080": listen tcp 0.0.0.0:8080: bind: address already in use
```

The agent and the base image's entrypoint read these files, and the deployment puts them at these paths:

| Path | What |
| --- | --- |
| `/etc/authz/providers` | The provider files, each named `*.json`, which name the providers whose tokens the agent accepts: [The tokens the agent accepts](#the-tokens-the-agent-accepts). The agent reads them at the start alone, and a directory without a usable provider stops the start |
| `/etc/topology/data` | The topology of a composite, whose namespaces the agent accepts Kubernetes tokens from besides its own. The agent reads it every 20 seconds while the provider `kubernetes` is configured, and needs no such file: without a readable one it accepts its own namespace alone and logs a warning |
| `/var/run/secrets/tokens/netcracker/token` | The token that the agent sends in `k8s`, and in `hybrid` when a file is present here at the start (ADR-0096 R2): the projected token for the audience `netcracker`, which the chart mounts here. The agent reads it again every 15 seconds (R22) |
| `/var/run/secrets/tokens/kubernetes/token` | The token that the agent sends to the API server when it loads the keys of the provider `kubernetes`. The path is `jwksBearerTokenFile` of the provider file, and this one is what the chart writes there and mounts, unless `trustedProviders.kubernetes.jwksAuthentication` is `none`. The agent reads the file before each load of the keys, and one that is missing or empty at the start stops the start |
| `/tmp/cert` | Private CA certificates in `.crt`, `.cer`, and `.pem` files, added to the system trust store by the base image's entrypoint when the container starts; see [Trusting a private CA](#trusting-a-private-ca) |

The base image's entrypoint also reads `SIGTERM_EXIT_DELAY` (default `10`, not read by the agent and not set by the
chart): seconds between `SIGTERM` and its delivery to the agent; see [Stopping the agent](#stopping-the-agent).

The policy source is the only way policies reach the agent. A pull that fails keeps the published snapshots and is
retried on the next tick. The first failure writes a warning with its cause, a failure with another cause writes
another, and a failure the same as the previous one is logged at `debug`. After a run of failed pulls, the first pull in
which the source answers and both documents parse writes an info line such as `policies: pulled from
http://policy-admin:8080 again after 3 failed pulls over 1m30s`; it does not say that any tenant got a new snapshot,
which the warnings of a partial load report. A pull also fails when a document is larger than the policy source response
allows ([Limits](#limits)).

`authz_agent_policy_last_successful_pull_timestamp_seconds` on `/prometheus` is the Unix time of the last pull in which
the source answered and both documents parsed, whether the agent accepted the policies of every tenant, of some, or of
none. It has no series until the first such pull, and while the pull is disabled. An alert on `time()` minus this value,
at a threshold you choose, shows how long a replica has gone without reading the source, during which it allows what
newer policies revoke. It does not show that the pulled policies are in use: `authz_agent_policy_tenants` counts a tenant
whose candidate is rejected as `stale` where it keeps its previous snapshot, and as `none` where it has no snapshot.

At the default level the service reports what it could not do: a policy that failed to evaluate or a document it
could not store. `debug` adds a line per decision, per rejected legacy request, per unmatched route and per policy
load. A decision that denies is not a failure of the agent, so only its `debug` line reports it. The line carries the
tenant, the number of decisions, how many of them deny, and the reasons of the denials, the only place that gives them:

```text
decision path=authorize tenant=default decisions=3 denied=1 reason="PIP resolution failed: subject.g; PIP \"subject.g\" answered 204; only 200 is read"
```

For check/filter it carries `result` in place of the numbers, and `reason` where `Incoming-Token` was refused, the
tenant has no published policies, a target, a condition, or a predicate depends on a value the agent does not know, the
filter [cannot be written in a dialect](#a-deny-rule-that-empties-a-list) that a rule declares, or the filter is
[over its size limit](#the-size-of-a-filter). For a target or a condition, the reason is that of a check, such as
`PIP resolution failed: subject.g`. It also names a PIP that check/filter does not call because the call would
[send the resource](#a-pip-that-depends-on-the-resource). The reason can name a failed source that the filter read but
that did not change the answer, such as one in the target of a policy whose rules allow nothing. Any other `DENY`
carries `result` alone. The tenant is the one the request is decided in
([The tenant of a request](#the-tenant-of-a-request)). The line holds no other claim, no header, and no value of the
resource.

A request whose token in `Authorization` is refused writes a line with the header and the reason code instead, and a
refused `Incoming-Token` writes one before the line of the denial. Once the signature of the token verified, the reason
code is followed by a detail:

```text
request refused path=/access/v1/check/resource status=401 header=Authorization reason=TOKEN_SIGNATURE_INVALID
token refused path=/access/v1/check/resource header=Incoming-Token reason=TOKEN_EXPIRED detail="token expired at 2026-12-25T10:00:00Z"
```

A request refused because its caller may not name the tenant, or because the default tenant has no ID yet, writes this
line instead, with an empty `tenant` where the request names none and the default tenant has no ID yet:

```text
request refused path=/access/v1/check/resource tenant=default status=403 reason=CALLER_TENANT_MISMATCH
```

Every line of the log, except the one that says why the agent stops, writes an unprintable character of a value it
quotes escaped, such as a line break as `\n`, and cuts a value that takes more than 4096 bytes: its start and its end
remain, with ` … ` between them. This covers the headers that start a line about a request, `X-Request-Id` as
`request_id`, `Tenant` as `tenant_id`, and `X-Channel-Request-Id` as `x_channel_request_id`, and the lines of the
platform libraries and of the Go standard library, whose whole message counts as one value. So a request, the answer or
the certificate of a server, and the policy export cannot start a line of their own in the log or fill it. Only the
stack of a panic spans several lines.

The log departs from this when the reader of the standard output, such as a log collector, stalls: while one write
blocks for 5 s, a line that waits behind it is written by the platform logger with those headers and that message as
they are. An error line dated `0001-01-01T00:00:00.000` with the message `Possibility of deadlock or circular
dependency. Perhaps, you use wrong custom log format` comes first. A request alone cannot cause this.

A request whose handler panics is answered 500 and counted in `authz_agent_handler_panics_total` on `/prometheus`,
labeled with the port it came to (`surface`: `internal` or `public`) and the matched route pattern. The first panic
raised at a place in the code is logged at error with its stack; later panics there are logged at `debug`, without a
stack.

A line written about one request carries its ID under `request_id`, the same ID the response carries in `X-Request-Id`.
The warnings about a PIP and about a filter over its size limit are the exception: each reports on a PIP or a tenant
rather than on one request, and prints `request_id=-`. Each call of a PIP, the entitlements service, or the permission
scope carries the request ID in `X-Request-Id` too.

`GET /health` answers 200 as long as the process serves requests. It does not wait for a signing key, the policy source,
or tenant-manager: a restart repairs none of them, and `/ready` carries what the agent waits for. On the internal port,
its `snapshots` member lists each tenant of the last policy load: whether it is `ready`, the
snapshot it answers from, the sets, policies, and PIPs it cannot evaluate (`failures`), what the load left out
(`dropped`), and the `rejected` reason of a candidate that was not published; its `orphans` member lists the elements
that name no tenant, except a top-level set of status `INACTIVE`, `DRAFT`, or `ARCHIVED`, which the agent leaves out.
How a request is decided over a part under `failures` is in [Parts the agent cannot
evaluate](#parts-the-agent-cannot-evaluate). A load writes a warning for each element under `orphans` or `dropped`, each
part under `failures`, and each tenant whose candidate is rejected, unless the previous load had the same one. An
element is the same when its kind, its ID, and the reason match, whatever its position in the document; the warning and
`/health` name a set or a PIP declaration by its position in this load's document. A tenant keeps its previous snapshot
when a new candidate is rejected; a tenant rejected on its first load is not ready and denies every check request. The
gauge `authz_agent_policy_tenants` on `/prometheus` counts the tenants by the snapshot they answer from: `current`,
`stale` (an earlier snapshot, after a rejected candidate), or `none`. The gauge `authz_agent_policy_tenants_failing`
counts the tenants whose snapshot has a part listed under `failures`; such a tenant is counted as `current` or `stale`
too.

`GET /ready`, on the internal port, answers 200 `{"status":"ready"}` from the first moment at which the agent holds
signing keys, policies, and the ID of the default tenant all at once. Until then it answers 503 with the `snapshots` of
`/health` under `details`, and its `message` names each condition that is not met, separated by semicolons:

- `no usable key yet of provider kubernetes`, or `no usable key yet of realm "cloud-common" of provider
  identity-provider` for a realm of `readinessRealms`: the agent holds no signing key of that provider or realm. It
  retries after 1, 2, 4, 8, and then every 10 seconds, and logs a warning with the cause for each failed attempt.
- `no snapshot accepted yet for tenants <tenants>`, while a tenant rejected on its first load has no snapshot, or
  `policies not loaded yet` before any load. An empty `AUTHZ_PAP_CLIENT_SOURCE_URL` or an
  `AUTHZ_PAP_CLIENT_PULL_INTERVAL` of `0` disables the pull and this condition with it.
- `default tenant "<name>" not resolved via tenant-manager yet`, with `AUTHZ_TENANT_MANAGER_URL` set.

Once ready, the agent stays ready: a pull or a load of keys that fails later, or a later load that rejects a tenant,
keeps what is published.

The `debug` line of a check request refused for want of the ID of the default tenant names that state by the reason code
`DEFAULT_TENANT_NOT_TRANSLATED`. The agent sends the lookup with its own token, so it is not ready while it has no valid
token either. It retries the lookup after 1, 2, 4, 8, and then every 10 seconds, and logs a warning for each failed
attempt. The warning names `AUTHZ_DEFAULT_TENANT`, `AUTHZ_TENANT_MANAGER_URL`, and the cause, such as a refused
connection, an HTTP 404, or `m2m token: no token yet`. Once the name resolves, the agent logs `default tenant:
AUTHZ_DEFAULT_TENANT "<name>" resolved to "<ID>" via tenant-manager` at info.
Until tenant-manager resolves the name, every check route answers 503 with an empty body and `Retry-After: 60` to a
request that needs the ID of the default tenant: one that names no tenant, and one whose token in `Authorization` is not
an M2M token and has no non-empty `tenant-id` claim, whichever tenant the request names. The policy data held under the
name is never used for such a request. A request that names its tenant, from an M2M caller or from a caller whose
`tenant-id` claim names that tenant, is decided as usual.

`GET /health` on the public port answers 200 with the status `healthy` too, and counts the tenants instead of naming them: `tenants`, `served` (with a published snapshot), `rejected` (whose latest candidate was
rejected), and `failing` (whose snapshot has a part listed under `failures`). It names no tenant and no reason.

### How long a request waits for a PIP

A decision request has no deadline of its own: `AUTHZ_PIP_TIMEOUT` bounds each call of a PIP, the entitlements
service, or the permission scope separately, from the connection attempt to the end of the response. When the called
service does not answer, such as one that accepts the connection and never responds or one whose host drops the
packets, a request waits up to about

```text
(ceil(items / 4) × per-item calls + shared calls) × AUTHZ_PIP_TIMEOUT
```

- `items` is the number of items in a bulk request, with each operation of a bulk/operations item counted as one item,
  and 1 for `check/resource` and `check/filter`. The agent evaluates up to 4 items of one request at a time
  ([Limits](#limits)).
- `per-item calls` is the largest number of PIP calls one item makes whose request differs from item to item, such as
  a FILTERED PIP or `requestAttributes` that carry resource values. An item makes these calls one after another.
  `check/filter` makes no call that would [carry an attribute of the resource](#a-pip-that-depends-on-the-resource).
- `shared calls` counts the calls made once per request: the entitlements service, the permission scope, and each PIP
  whose request is the same for every item. A failed call is not repeated within the request.

A bulk request of 50 items, each reading one FILTERED PIP with a request of its own that is never answered, waits about
13 × 2 = 26 seconds with the default timeout. The agent does not cancel these calls when the caller disconnects, so a
caller that gives up and retries adds the calls of its new request to those still waiting. A deadline for the whole
request is tracked in [issue #372](https://github.com/Netcracker/qubership-authz-agent/issues/372).

An agent that receives `SIGTERM` or `SIGINT` accepts no new connection and exits after at most 10 seconds. It answers
a request in flight that ends within that time. A request that waits longer, such as the bulk request above, gets no
answer.

### The url of a PIP

The `url` of a GENERAL or FILTERED PIP may hold one placeholder, `${subject.id}`, in its path or its query. Its value
goes into the url as written. It has to be a string of the characters `A`–`Z`, `a`–`z`, `0`–`9`, `-`, `.`, `_`, and `~`
that is not empty, `.`, or `..`; a number or a boolean is refused. For any other value the agent makes no call and the
source fails. A warning names the PIP, its tenant by ID and, for an invalid character, the first character it refused.

```text
PIP "subject.g" of tenant "default": call not made (the value of ${subject.id} holds "?", which a value in a url may not hold), so the PIP fails
```

The agent warns once for each PIP and kind of reason, whatever character it names. The permission scope and
entitlements services hold the subject ID in their path to the same rule, and count a URL refusal for a supplied
ID the agent refuses. An absent or null ID makes no call and counts no URL refusal.

Any other placeholder in a url, such as another attribute of the subject, a HEADER or TOKEN PIP, or `${resource.id}`,
gets no value, and neither does `${subject.id}` in the host or in the fragment. The agent lists such a PIP under
`failures` at load and never calls it, so every condition that reads it finds the source failed. The same holds for a
URL with a scheme other than `http` or `https`, no host, a port above 65535, or invalid syntax. After substitution the
URL must also pass the check the agent makes before every call. It refuses a space, `"`, `<`, `>`, `\`, `^`,
`` ` ``, `{`, `|`, `}`, a control character, a Unicode space such as U+00A0 or U+3000, a second `#`, and a `%` that two
hex digits do not follow. It refuses `[` and `]` in the path, and before the path anywhere but around an IP address that
is the whole host. The reason under `failures` says what it refused, as in
`the url holds "\u00a0", which a url may not hold`.
`requestAttributes` are not limited this way: their values go into the JSON body of the request. Where they read a value
that the agent cannot read, the agent makes no call and the PIP fails, instead of sending `null`:

- a jsonPath selection over the claims or the resource that stops at the [work limit](#limits);
- a `defaultValue` of a HEADER or TOKEN PIP over a [value limit](#the-limits-on-the-size-of-a-value), on a request that
  needs the default;
- a PIP with two declarations that differ, which `/health` lists as `isolated: declared 2 times`. One named like a
  built-in attribute of the subject, such as `subject.id`, does not count, since `requestAttributes` read the attribute;
- a `${subject.…}` placeholder that is a whole value, such as `{"a": "${subject.inner}"}`, and names anything but
  `subject.id`, `subject.name`, `subject.type`, `subject.roles`, `subject.scopes`, `subject.serviceAccount`,
  `subject.isM2M`, or a HEADER or TOKEN PIP that the tenant declares. That covers `${subject.permissions}`,
  `${subject.entitledResources}`, a GENERAL or FILTERED PIP, and a PIP the tenant does not declare. `/health` lists the
  PIP that has the `requestAttributes`, with a reason such as
  `${subject.inner} in requestAttributes: it names a GENERAL PIP, and a call carries only the value of a HEADER or TOKEN
  PIP`. A placeholder inside a longer text or a list goes in as written.

A value the request does not have, such as a claim the token lacks, goes in as `null`. A PIP with the `httpMethod`
`GET` sends no `requestAttributes`, so none of these keeps it from being called. The agent warns of a call it does not
make once for each PIP and kind of refusal, for as long as the process runs. Neither the interval of the other PIP
warnings nor the record of a later `ok` call applies to it.

The agent appends the path of its call to the `url` of a PERMISSION_SCOPE PIP, so that URL may hold no `?` and no `#`.
A URL it refuses fails the permission scope of every request.

### A PIP that depends on the resource

`check/filter` has no resource, so it does not call a GENERAL or FILTERED PIP whose `requestAttributes` read an attribute
of the resource, such as `{"id": "${resource.id}"}` or `{"id": "${resource}"}`. The value of the PIP is unknown there,
which is not a failure: the agent writes no warning, and `authz_agent_pip_calls_total` counts no call.

- An `ALLOW` rule whose target or condition depends on the PIP adds no rows, also with a predicate.
- A `DENY` rule whose condition depends on the PIP denies every row, also with a predicate.
- A predicate that holds the PIP as a placeholder, such as `x==${subject.p}`, makes the whole answer `DENY` where its
  rule applies. The `debug` line of the decision then carries the reason `${subject.p} reads a PIP that depends on the
  resource, which check/filter does not have`.

To filter by such a value, write the comparison with the resource into the condition and the predicate of the rule, or
declare a PIP that sends only attributes of the subject. `check/filter` calls a PIP whose call carries no attribute of
the resource: `${resourceType}` is not one, a placeholder inside a longer text or a list, such as `["${resource.id}"]`,
goes in as written, and a PIP with the `httpMethod` `GET` sends no `requestAttributes`. The other checks have the
resource and call every one of these PIPs.

### Status codes and redirects of a PIP

A PIP, the entitlements service, and the permission scope are read only from an answer with status 200. Any other status
fails the source, 204 and every other 2xx included: a DENY rule over a failed PIP applies, an operand on
`subject.entitledResources` fails, and so does an iterate over the permission scope. The agent records an internal
reason for a denial, for example `PIP resolution failed: subject.g; PIP "subject.g" answered 204; only 200 is read`.
The resource check and bulk APIs return the decision without that reason; the `debug` line of the decision gives it.
To diagnose a source failure, check the
PIP counters and warnings. A warning shows the URL without its user information, query or fragment and cuts it to the
length in [Limits](#limits). The agent shows a URL as `<hidden: may hold a password>` if it has an `@` outside its user
information or names a user under a scheme other than `http` and `https`.

A call follows a redirect (301, 302, 303, 307, or 308 with a `Location`) when all of these hold:

- the `Location` names the host of the url the call started from;
- the `Location` keeps the scheme and the port of that url, so a move from `http` to `https` is not followed;
- the request it answers is a GET, or the redirect is a 303;
- the call has not yet followed as many redirects as [Limits](#limits) allows.

The agent sends its token on each request it follows. A request that follows a redirect is a GET with the body and the
`Content-Type` of the call, so a POST answered 303 sends its `requestAttributes` again to the `Location`. A redirect
that breaks a condition fails the source, with no request to its `Location`, and the reason names the condition:
`another host`, `another port`, `another scheme`, the method, such as `only a 303 of a POST is followed`, or `more
than 5 redirects`, as in
`PIP "subject.g" answered 302 with a redirect that is not followed: another host`.

The pull from `AUTHZ_PAP_CLIENT_SOURCE_URL` and the lookup at `AUTHZ_TENANT_MANAGER_URL` follow a redirect under the
same conditions. A pull or a lookup that meets another redirect fails. The warning it logs carries an error that names the url that answered with the redirect, the
status, the origin of the `Location`, the condition it breaks, and the setting to change. The url the agent sent is
shown whole, unless it has an `@` in its path: the start refuses a setting whose URL has a user. A redirect target
appears only by its origin because the server that redirected wrote its path. After a redirect the error also names the
original URL, as in `the redirect target on http://pap:8080 (from http://pap:8080/access/v3/config/pips)`.
A URL with an `@` outside its user information, in the path, query, or fragment, may hold part of a password in
what is read as its host. That URL and every URL a redirect made after it, is shown as `<hidden: may hold a password>`,
the `Location` of the refused redirect included, even on another host. The rule also covers an `@` in a dot segment
that resolving the `Location` drops. The error reads as in:

```text
fetch pips: http://policy-admin:8080/access/v3/config/pips answered 302 with a redirect to https://policy-admin:8443, which is not followed: another scheme; set AUTHZ_PAP_CLIENT_SOURCE_URL to a base url whose routes answer without a redirect
```

The warning about the default tenant names `AUTHZ_TENANT_MANAGER_URL` in the same way.

A fetch or a lookup that fails otherwise names the url that failed, shown by the same rule. Where that url is hidden,
the error names only the kind of failure, such as `connection refused` or `the host name did not resolve`, since the
text of a DNS or connection error names the host and the port. A redirect whose `Location` does not parse fails with
an error such as `answered 302 with a Location that does not parse`, which quotes none of the `Location`. A pull that
fetches both documents and fails to load them reports `load snapshots:` and the cause.

An `AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL` with an `@` in its path is shown as `<hidden: may hold a password>` too, in the
lines the agent logs at the start and in the warning of a failed token fetch. That warning then names only the kind of a
connection failure, and gives the status of an answer without its body, since a server can repeat the URL there.

`authz_agent_pip_calls_total` on `/prometheus` counts the calls of a PIP, the entitlements service, and the permission
scope by `tenant`, `pip`, and `outcome`. Equal calls of one decision request count once, and a call whose decision
request ended first, cancelled or past its deadline, is not counted. The outcomes are `ok` (status 200 with an empty
body or one JSON value), `status` (any other status), `body` (status 200 with a body that is not one JSON value in valid
UTF-8, or a permission scope of a shape the agent cannot read), `timeout`, `transport`, `too_big` (a body over the limit
of a PIP response, one whose estimated memory would exceed the budget of the decision request, or a permission scope
with too many policies, see [Limits](#limits)), `redirect` (a redirect not followed), `no_token`,
`url` (no call made, see [The url of a PIP](#the-url-of-a-pip)), or `request_attributes` (no call made, because
`requestAttributes` read a value the agent cannot read, see [The url of a PIP](#the-url-of-a-pip)). Every outcome but
`ok` fails the source, and the warning for a permission scope names what is at fault.

`authz_agent_pip_answers_refused_total` counts by `tenant`, `pip`, and `reason` the values of a source that the agent
read and then refused, though the call that brought it counts `ok`. The reasons are `too_big_record` (a record that
would take what the decision request keeps past its limit, see [Limits](#limits)), `index` (a list too big to look up,
see [The limit on looking up spellings of one number](#the-limit-on-looking-up-spellings-of-one-number)), and
`too_big_value` (too many elements or too many bytes in strings, member keys and numbers, individually or in total, see
[The limits on the size of a value](#the-limits-on-the-size-of-a-value), or an answer in which the `jsonPath` of the PIP
stopped at its work limit, see [Limits](#limits)). A refusal fails the source for the decision
request, except that `index` fails a source other than the permission scope only for the decisions that need the lookup
in this list, which a list on the left of `IS SUBSET` or `IS NOT SUBSET` can need
([the table](#the-limit-on-looking-up-spellings-of-one-number) says when); the other items of a bulk request read the
value. A refusal counts once for each call whose answer the agent refused, and a call that failed counts none. Its `pip`
can also be `subject.permissions`, the mapping tables, which make no call. A source whose calls count `ok` while this
counter grows answers, and the agent cannot use what it answers. A refusal writes a warning at most once per interval
for each source and reason, and leaves the state of the source as it was, so the next `ok` call writes no informational
record:

```text
PIP "subject.g" of tenant "default": a value of the source holds a list whose elements are equal and written differently, such as the numbers "1" and "1.0" written as strings, so looking a value up among them would take more than 16 steps, so the source fails for each decision that needs this lookup, which a list on the left of IS SUBSET or IS NOT SUBSET can need; make the source write equal elements the same way
```

The log tells PIPs apart by their name and tenant. The first failure of a PIP by a status other than 200, a body that is
not JSON, a timeout, a transport error, a body over a limit, or a redirect writes a warning that names its url, and so
does a failure of another kind or from another origin. A `no_token` failure writes no warning, and a `url` failure
writes the warning that section shows. The warning of a timeout that `AUTHZ_PIP_TIMEOUT` set names the setting and
what to change:

```text
PIP "subject.g" of tenant "default": the call of http://pip:8080/groups failed (no response within 2s, set by AUTHZ_PIP_TIMEOUT), so the PIP fails until a call of it answers; make the service answer within 2s, or raise AUTHZ_PIP_TIMEOUT if its calls take longer
```

The warning of a redirect the agent does not follow names the url that answered with it, the status, and the origin of
the `Location`. The url of the PIP is shown without its user information, query, and fragment, and a url a redirect
made by its origin alone, followed by the original URL, as in
`the redirect target on http://pip:8080 (from http://pip:8080/groups)`. A URL the pull hides is hidden by the same
rule, and the cause of a failure beside it names only the kind of failure:

```text
PIP "subject.g" of tenant "default": http://pip:8080/groups answered 302 with a redirect to http://other:8080, and the agent does not follow it (another host), so the PIP fails; set the url of the PIP to the address that answers
```

A redirect the agent follows writes a warning too, once for each PIP and origin of the `Location`. Since it names only
that origin, it says where to read the address:

```text
PIP "subject.g" of tenant "default": http://pip:8080/groups redirects to a url on http://pip:8080, and the agent follows it; set the url of the PIP to the final Location that a call of http://pip:8080/groups gets with the PIP's configured HTTP method, the agent's token and the same query and body
```

A call of that PIP that counts as `ok` after a failure warning writes an informational record. A way of failing is
the outcome and the origin (scheme, host, and port) of the url that failed or, for a redirect, of its target.
Ways also differ by the status of a `status` failure, the reason for a `redirect` failure, the fault in a permission
scope, and whether `AUTHZ_PIP_TIMEOUT` caused a timeout. A 500 and a 503 from one origin are two ways.
A PIP writes at most one warning per interval for each way it fails, where the ways past the limit share one,
and one informational record per interval. This bounds the log even when a PIP alternates between success and failure.
A change inside that interval is written by the first call of the PIP after it. The counter is not limited this way.

`authz_agent_pip_redirects_total` counts the redirects by `tenant`, `pip`, and `outcome`: `followed`, `another_host`,
`another_port`, `another_scheme`, `method`, or `too_many`. The agent keeps a bounded list of the PIPs whose failures it
warns of, and one bounded list for the warnings of followed redirects, refused URLs, and refused `requestAttributes`
together. Past a bound it writes no warning for a new one, and the counters still count; [Limits](#limits) gives both
bounds and the interval between warnings. A PIP that redirects at all should have its url set to the final address, the one that answers 200. The
entitlements service and the permission scope service take a base URL, to which the agent appends
its own path: `AUTHZ_ENTITLEMENTS_URL`, and the url of the `PERMISSION_SCOPE` PIP. Their warnings name that setting and
ask for a base URL.

### Parts the agent cannot evaluate

The internal `/health` lists under `failures` each part of a tenant that the agent cannot evaluate, such as a PIP the
tenant does not declare, a PIP whose url gets no value, an isolated set or policy, or a set the legacy service never
evaluates. The rest of the tenant is served, and the part decides a check request as its kind does:

- A missing or unusable PIP gives a failed value, as a PIP whose call failed does. A rule whose condition depends
  on that failure denies the resource. A comparison with a second operand that decides it alone, such as an attribute
  the resource does not have, does not depend on the failure. If only the `defaultValue` of a HEADER or TOKEN PIP
  exceeds a [value limit](#the-limits-on-the-size-of-a-value), the failure applies only when the request needs the
  default.
- `subject.permissions` is such a failed value where the tenant declares no MAPPING PIP, and where two declarations of
  one PIP name differ and one of them is a MAPPING PIP, even beside another MAPPING PIP that is usable. The entry under
  `failures` reads `the tenant declares no MAPPING PIP to give the permissions` or `isolated: declared 2 times`. The
  permission scope of an iterate fails the same way where two declarations of one PIP name differ and one of them is a
  PERMISSION_SCOPE PIP, even beside another PERMISSION_SCOPE PIP that is usable. A PIP fails too, without a call, where
  its `requestAttributes` read a value that the agent cannot read ([The url of a PIP](#the-url-of-a-pip)).
- A set or a policy under `failures` has an unknown decision wherever its target lets it apply: a resource whose answer
  depends on it is denied, and one that the other parts decide whatever it gives is decided by them.

`subject allowed` and `subject denied` ask for the decision of an operation, whose policies may ask for another one. The
agent evaluates these decisions up to level 5 ([Limits](#limits)). A deeper one, such as the sixth in a cycle where
reading requires `subject denied 'write' on resource` and writing requires `subject allowed 'read' on resource`, has an
unknown value under both operators and calls no PIP that its policies read, with one exception: where they iterate over
the permission scope, the agent may call the PERMISSION_SCOPE PIP once for the request. A resource whose answer depends
on such a decision is denied.

The internal reason starts with `PIP resolution failed`, followed, where it has names to give, by `:` and a
sorted list of the sources the denial may rest on: the PIPs whose call failed during the request, the sources that
failed before evaluation, such as `subject.entitledResources` of a user when no entitlements URL is set, and
every part under `failures` that a policy reads which may apply to the type and the operation of the resource, a policy
as `policy <id>` and a set as `set <id>`, as in `PIP resolution failed: policy p, subject.g`. An operation whose
decision such policies ask for deeper than level 5 is in the list as `operation <name>`. A policy may apply where
its targets on the resource type and the operation allow it; what else they test, such as a role or an attribute, is not
weighed. A policy of another operation of the type counts too where one of those policies asks for that operation with
`subject allowed` or `subject denied`. A part that fails only on a request that needs a `defaultValue` over a value limit is left out of that list: the
source is named only where the request needed the default. A part marked `"filter": true`, such as a parameter of a customPredicate, is
read only by check/filter, and a check request neither depends on it nor names it in its reason. A filter request that
reaches its rule under targets that hold answers DENY. Where a target on the rule's path is unknown, the rule counts as
one whose condition is unknown, and the combining algorithms combine it with its siblings.

### Policy data the agent isolates or rejects

A `target`, `condition`, `combiningAlgorithm`, `effect`, `status`, `type`, or `ruleType` that is empty or holds only
characters up to U+0020 isolates its node: a field of a rule or a policy isolates the policy, and a field of a set
isolates the set. The node is a part the agent cannot evaluate
([Parts the agent cannot evaluate](#parts-the-agent-cannot-evaluate)), and `/health` lists it with the reason
`the <field> is blank`, after the rule that holds it where a rule does, as in
`isolated: rule "r1": the condition is blank`. Leave the field out instead to get its default. Issue
[#406](https://github.com/Netcracker/qubership-authz-agent/issues/406) asks for goldens of legacy's answer.

An isolated node, and a set the legacy service never evaluates, such as one with an `iterate` over anything but
`subject.permissionScope`, keeps only its target. Its other text rejects no candidate of the tenant: not an unknown
`effect` or `combiningAlgorithm`, a condition the agent cannot parse, or an `iterate` inside an `iterate`. In a node the
agent evaluates, each of these rejects the candidate. A field with a JSON value of the wrong type, such as a number in
`effect`, rejects it in any node. The exception is
[the depth of policy sets](#the-depth-of-policy-sets), which counts the sets inside such a node too.

The `type` `SIMPLIFIED` has no other effect on a decision: a set is evaluated by its targets, conditions, and
algorithms. A set of the `type` `SIMPLIFIED` with the target `true` applies to every resource type, and its policies may
name an operation, a condition, and predicates.

A warning of the tree and a form of a rejected candidate in `/health` name the node by its path from the top-level set
down, as in `set "a" > set "b" > set "c" > set "d" > policy "p" > rule "r"`. A form of a comparison the agent cannot
translate, or of a PIP that a condition reads, names only the innermost set, the policy, and the rule, as in `set "d" >
policy "p" > rule "r" > rule_condition`; a form of a PIP declaration names the PIP, as in `pip "subject.g"`. An element
under `dropped` names it by the same path in its own notation, as in `policy set 0 "a": policy set "b": policy "p"`.
Nothing inside a set deeper than the limit ([The depth of policy sets](#the-depth-of-policy-sets)) is noted.

An entry under `failures` names only the ID of the node's own set, and of its policy or its PIP where it has one,
unquoted, as in `{"set": "b", "policy": "p", "reason": "isolated: ..."}`. The warning a load writes for such a part
names it the same way: `policy set b: policy p: isolated: ...`.

In all of these, an ID or a name longer than its limit ([Limits](#limits)) is cut and followed by `…`, after the closing
quote where the ID is quoted. A condition, a jsonPath, or an error that a reason or a form quotes keeps, where longer
than its limit, its start and its end, with ` … ` between them. The reason of a failure and the text of a form are cut
at their limit too. The `rejected` reason gives the number of forms and the first form, cut at its limit.
See `rejected.forms` for the full list.

## The tokens the agent accepts

A check request carries a Bearer token of its caller in `Authorization`, and may carry one of the user it asks for in
`Incoming-Token`. The agent accepts a token where a provider file names its issuer, a key of that issuer verifies its
signature, and it is current, with 30 seconds allowed for a difference between the clocks.

| Header | The token is missing or refused | The signing keys of its issuer cannot be loaded |
| --- | --- | --- |
| `Authorization` | 401 with an empty body and `WWW-Authenticate: Bearer error="invalid_token"`; without the `error` where the header is missing or names another scheme | 503 with an empty body and `Retry-After: 60` |
| `Incoming-Token` | Missing or empty: the request is decided for the caller. Refused: 200 with every resource denied and no PIP called, unless the caller may not use the tenant | The same 503 |

The agent checks the token in `Authorization` before it reads the body: a request whose token is missing or refused gets
the answer of the first row whatever its body and its `Content-Encoding` hold. The exception is a request that the agent
does not receive whole. It is answered before any token is checked: 408 where it takes over 5 seconds to arrive, 413
where its body is over 4 MiB on the wire, 431 where its headers are too large, and 400 where it is not valid HTTP
([Limits](#limits)). A body the agent cannot read gets 400, and one over 4 MiB once decompressed gets 413, before the
agent checks `Incoming-Token` and the tenant of the request.

The `debug` log gives the reason code of a refusal, such as `TOKEN_ISSUER_UNKNOWN` where no provider file names the
issuer, `TOKEN_SUBJECT_INVALID` where `sub` is a number, a boolean, a list, or an object, or `TOKEN_ROLES_INVALID` where
`realm_access` is not an object or `realm_access.roles` is not a flat list; the response does not.
[ADR-0091](../../docs/decisions/20261029-authz-agent-adr-0091-verify-tokens-before-policy-evaluation.md) defines the
checks and the codes, and
[ADR-0092](../../docs/decisions/20261029-authz-agent-adr-0092-tokens-in-authorization.md) which token is an M2M token.

The providers come from the files named `*.json` in `/etc/authz/providers`, which
[ADR-0104](../../docs/decisions/20261123-authz-agent-adr-0104-trusted-provider-files.md) defines and whose JSON Schema is
[`provider-file.v1.schema.json`](../../api/provider-file.v1.schema.json). The chart writes them from its
`trustedProviders` value. A deployment without the chart mounts its own, for example for the realms of a Keycloak:

```json
{
  "providers": {
    "identity-provider": {
      "type": "realms",
      "issuerTemplate": "https://sso.example.com/auth/realms/{realm}",
      "jwksUri": "http://identity-provider:8080/auth/realms/{realm}/protocol/openid-connect/certs",
      "readinessRealms": ["cloud-common"],
      "audience": {"mode": "ignore"}
    }
  }
}
```

A provider has one of two keys, and the key decides how its tokens are checked:

- `identity-provider` signs the tokens of users and services. With the type `realms` it covers every realm whose name
  stands in place of `{realm}`, and with the type `single` one `issuer`. The agent loads the keys of the realms in
  `readinessRealms` before it reports ready, and those of any other realm at its first token.
- `kubernetes` is the API server, which signs service account tokens. Such a token has the audience `netcracker` and
  comes from the namespace in `POD_NAMESPACE` or from one that `/etc/topology/data` names.

An issuer is compared with the `iss` of the token byte for byte. The agent reloads the keys every hour, and at once,
within the [limits](#limits), for a token whose key it does not hold.

## The tenant of a request

A check request is decided by the policies of one tenant. Its ID is the first of these that is present and not empty:
the `tenant-id` claim of an `Incoming-Token` that is accepted and is not an M2M token, the `tenant_id` query parameter,
the `Tenant` header, and the ID of the default tenant, `AUTHZ_DEFAULT_TENANT`. Of a repeated parameter or header, the last
value counts. Where the parameter or the header contradicts the claim, the claim decides and the agent logs a warning
with both names.

The token in `Authorization` limits the tenants a request may be decided in. An M2M token allows any tenant. Any other
token allows only the tenant of its `tenant-id` claim, or the default tenant when the token has no such claim or an
empty one; a claim that is not a string matches no tenant. A request for another tenant is answered 403 with an empty
body.

A tenant with no published policies, such as an ID the policy source does not know, denies every item, for the
reason `no policies are published for tenant <id>` in the `debug` line: `check/resource` answers `false`, a bulk route
allows no id, and `check/filter` answers `DENY`. Until tenant-manager resolves the name of the default tenant, a request
that names no tenant, and a request whose token in `Authorization` is not an M2M token and has no non-empty `tenant-id`
claim, are answered 503, as described under `/ready` above.

## The `userId` query parameter

The agent does not support `userId` yet. A request to a check, bulk, or filter route, `/access` or `/preview`, v1 or v2,
whose `userId` query parameter is not empty is answered 400, and no policy of the tenant is evaluated and no source is
called for it. An absent or empty `userId` changes nothing. Its `message` reads:

```text
The userId query parameter is not supported yet. To get the decision for another user, send that user's token in the Incoming-Token header.
```

This differs from the legacy service, which decides such a request for the user that `userId` names.
[#397](https://github.com/Netcracker/qubership-authz-agent/issues/397) tracks the support. The answer to a request
that the agent does not receive whole, the refusal of the token in `Authorization`, the 413 for a body that is over its
limit once decompressed, and the 400 for a body the agent cannot read or a missing `resourceType` come first. A request
whose `Incoming-Token` is refused, or whose caller may not use the tenant, gets the 400 for `userId`.

## The `resourceType` query parameter of `check/filter`

`check/filter` needs the `resourceType` query parameter. A request without it is answered 400, and no policy of the
tenant is evaluated and no source is called for it. Only the answer to a request that the agent does not
receive whole and the refusal of the token in `Authorization` come first. The `message` reads:

```text
The resourceType query parameter is missing. Send the type of the resources to filter, as in ?resourceType=ORDER.
```

An empty value, `?resourceType=`, is not refused: the policies decide the request for the empty string as its resource
type.

## Which policies apply to a request

A policy whose target rules out a request cannot change its decision or cause the agent to read more data or call
another source. For example, adding a policy for documents that reads the permission scope leaves checks and filters
for users unchanged. In a bulk request that includes both users and documents, the documents can still require that
call. This assumes the tenant's shared declarations stay the same.

Only targets rule a policy out by the resource type or the operation: the target of the rule, of its policy, and of the
sets above them. A condition does not count. A rule with the target `true` and the condition
`resourceType == 'doc' AND resource.b == 'z'` can apply to a request for the type `user`, so for that request the agent
checks `resource.b` against the [limits on a value](#the-limits-on-the-size-of-a-value), and may call the sources that
the condition reads. To keep a rule out of requests for other types or operations, put the resource type and the
operation in a target.

When a target might apply, the agent checks the values its conditions may read. Reordering alternatives of an `OR`
does not let a request bypass a [value limit](#the-limits-on-the-size-of-a-value).

## Comparisons in conditions

The rules by which a condition compares two values are
[ADR-0083](../../docs/decisions/20261024-authz-agent-adr-0083-operands-as-java-values.md). The ones below change what a
policy author can write and what a client can receive.

### Case

`==`, `!=`, `IN`, `NOT IN`, `CONTAINS`, `NOT CONTAINS`, `CONTAINS ANY`, `NOT CONTAINS ANY`, `IS SUBSET`, and
`IS NOT SUBSET` compare two strings ignoring case: `"abc"` equals `"ABC"`, and `'x' IN resource.l` holds for
`l = ["X"]`. The same holds for an element of a list compared with a string.

Two lists, or two objects, compare exactly: a string inside keeps its case, a number inside equals only a number of the
same value, and the names of the members of an object keep their case. So `resource.l == resource.m` is false for `l =
["X"]` and `m = ["x"]`, and for `l = [5]` and `m = ["5"]`, and true for `l = [5]` and `m = [5.0]`. `==` and `!=`
compare the outer lists as sets: their order and repeats do not matter, while each element compares exactly, so a list
inside keeps its order and repeats: `[1, 2] == [2, 1, 1]` holds, and `[[1, 2]] == [[2, 1, 1]]` does not. A list or an
object that is an element of a list compares the same way where `IN`, `CONTAINS`, `CONTAINS ANY`, or `IS SUBSET`
compares it with another list or object.

`MATCH` and `NOT MATCH` are the only tests of a string with case. A pattern compares a string exactly only when it
holds none of `*`, `?`, `.`, and the pair `()`, which match more than themselves, and none of `(`, `)`, `[`, `]`, `{`,
`}`, `+`, `^`, `$`, `|`, and `\`, which keep their meaning in a regular expression.

The regular expression a pattern stands for follows the RE2 syntax of the Go `regexp` package, not that of Java. A
pattern that this syntax refuses, such as `a)|(b` or the backreference `(a)\1`, leaves its policy out of
the evaluation: the decision of the policy, or of the set whose target holds the pattern, is unknown under its target,
and the tenant's other policies are evaluated as usual. The tenant then counts as `failing`. The internal `/health`
lists the isolated node under both `dropped` and `failures`.

An operand written `subject.<name>` reads the subject: a built-in attribute such as `subject.roles`, a key such as
`subject.permissionScope.region`, or a PIP of that name. An operand that is none of these, such as `subject.roles[0]`,
`subject.x-y`, or `subject.a.`, leaves its policy, or the set whose target holds it, out of the evaluation in the same
way. In both `dropped` and `failures` the reason starts with `isolated:` followed by the rule name if the operand occurs
in a rule, as in `isolated: rule "r1": operand subject.roles[0] names no subject attribute,
subject.permissionScope.<key>, or PIP`. To read the resource, write `resource.subject.roles[0]`. To check a role, write
`subject.roles CONTAINS 'admin'`. The admin refuses an invalid operand on upload. A `MATCH` pattern written
`subject.x-y` is the text of the pattern.

`subject.permissionScope` without a key is such an operand too, even where the tenant declares a PIP of that name, and
even inside a set with `iterate`. Its reason reads `operand subject.permissionScope names nothing of the subject without
a key; write subject.permissionScope.<key>, such as subject.permissionScope.region CONTAINS resource.region`. The admin
accepts the operand on upload, as the PAP of legacy does. Legacy then answers 400 to every check of the tenant, where
the agent lets the other policies decide.

An operand that names a PERMISSION_SCOPE PIP the tenant declares under another name, such as `subject.grants`, is such
an operand as well, since the PIP gives no value by its name. Its reason reads `operand subject.grants names a
PERMISSION_SCOPE PIP, which gives no value by its name; write subject.permissionScope.<key> inside a set with iterate,
such as subject.permissionScope.region CONTAINS resource.region`. The admin does not read the PIP declarations when it
checks a policy, so it accepts the operand. Where two declarations of that name differ, the operand reads a failed PIP
instead.

A comparison with `subject.isM2M`, such as `subject.isM2M == true`, is never true. The condition `subject.isM2M` alone
tests whether the token is M2M. The internal `/health` lists each such comparison under the tenant's `warnings`. The
load that finds it logs it once, and a later load logs it again only where a policy or a rule with no ID is inserted
before it.

A comparison with `subject.permissionScope.<key>` reads a value only inside a set with `iterate` over the permission
scope, and the target of that set is outside it. Outside, the comparison is false in a target, and the rest of the
target keeps its value: a rule with the target `subject.permissionScope.region CONTAINS 'r1' OR resource.a == 'x'`
applies where `resource.a` is `x`. In a condition it fails, as a comparison with a PIP whose call failed does.

Inside such a set, a comparison with a key that the grant of the pass lacks is true under `IS NULL` and false under
every other operator, `!=`, `NOT IN`, and `NOT CONTAINS` included. It is false also where the other operand is a PIP
whose call failed.

A `null` in a list equals nothing, not even another `null`, whatever source gives the list and on whichever side of the
operator it stands. The other elements compare as usual: over `["v", null]`, `CONTAINS 'v'` and `NOT CONTAINS 'x'` are
true. The `null` still counts as an element: `IS EMPTY` over `[null]` is false, and `IS SUBSET` with a list that holds a
`null` on the left is false. A filter predicate and a parameter of `customPredicate` leave the `null` out, and a list of
`null` alone is written there as an empty list.

A list of one element that is not a string, such as `[5]`, `[true]`, or `[null]`, stays a list where a GENERAL,
FILTERED, or TOKEN PIP gives it. A comparison that reads one value from it fails: `==`, `!=`, `<`, `<=`, `>`, `>=`, `IS
NULL`, and `IS NOT NULL` over it, `IN`, `NOT IN`, `MATCH`, and `NOT MATCH` with it on the left, and `CONTAINS` and `NOT
CONTAINS` with it on the right. Return `5` instead of `[5]`, or use an operator that reads a list, such as `subject.p
CONTAINS 5`.

A PIP that returns several different values, such as the header `v,w`, equals no single value. `==`, `!=`, `<`, `<=`,
`>`, `>=`, `IS NULL`, and `IS NOT NULL` over it are false. So are `IN`, `NOT IN`, `MATCH`, and `NOT MATCH` with it on
the left, and `CONTAINS` and `NOT CONTAINS` with it on the right. The rest of the condition or of the target keeps its
value, also when the other operand failed. To test such a PIP, use an operator that reads a list, such as
`subject.p CONTAINS 'v'`. A value that the PIP repeats, as in `v,v`, is that one value. Two numbers are one value where
`==` between them holds, such as `5` and `5.0`. The number `1` and the boolean `true` are two values.

`CONTAINS` and `NOT CONTAINS` treat `subject.roles`, `subject.scopes`, `subject.permissions`, and
`subject.entitledResources.of(...).as(...)` on the right in the same way: over a subject with two or more different
roles, `resource.tags CONTAINS subject.roles` and `resource.tags NOT CONTAINS subject.roles` are both false, and one role
compares as that role. To compare with each role, write `resource.tags CONTAINS ANY subject.roles`. Under the other
operators the four are lists however many values they hold, so `resource.tags == subject.roles` compares two whole lists
on either side of `==`.

Under `==`, an empty list equals an empty list and the string `'[]'`, on either side. An empty list is one of these:

- an attribute of the resource that is `[]`;
- a path with a filter, a wildcard, a slice, or `..key` that selects nothing from a list or an object that exists;
- `subject.roles`, `subject.permissions`, or `subject.entitledResources.of(...).as(...)` with no element;
- a key of the permission scope with an empty list.

An attribute that the resource does not have is not an empty list: `==` and `!=` over it are both false.

An operand that has no value equals nothing, also not `[]`, `'[]'`, or another operand without a value: an attribute,
`subject.id`, or `subject.name` that is `null`, the roles or the scopes of a subject without any, or a PIP that gives
`null` or `[]` or finds no header or claim. `!=` is the reverse, so `resource.tags != subject.roles` is true for
`tags: []` where the token has no list of roles, and false where that list is empty. A PIP with several values on the
other side makes both `==` and `!=` false.

A comparison with a failed value fails also beside an empty list or a `null`. For a tenant without a MAPPING PIP
`subject.permissions` has no value, so `resource.tags NOT CONTAINS subject.permissions` fails for a resource with `tags:
[]`: an `ALLOW` rule with this condition does not allow the resource, and a `DENY` rule denies it.

`CONTAINS`, `CONTAINS ANY`, and `IN` fail where the list they search is an attribute that is `null`: the left operand
of the first two, and the right operand of `IN`. The attribute is one of the resource, or `subject.serviceAccount`.
Their negations fail in the same cases. The exceptions, where the comparison is false and its negation is true, depend
on the other operand:

| Operator | Failed operand | Exception |
| --- | --- | --- |
| `CONTAINS` | An attribute that is `null`, on the left | The right operand has no value |
| `IN` | An attribute that is `null`, on the right | The left operand has no value |
| `CONTAINS ANY` | An attribute that is `null`, on the left | The right operand is an attribute that is `null`, an empty list, or a HEADER or TOKEN PIP that finds no header or claim |
| `CONTAINS ANY` | On the right, a GENERAL or FILTERED PIP that gives `null`, or the roles or the scopes of a subject without roles or without scopes | None |

An operand has no value where it is an attribute, `subject.id`, or `subject.name` that is `null`, or a PIP that gives
`null` or `[]` or finds no header or claim. So for a resource with `owners: null`, `resource.tags NOT IN
resource.owners` fails, also for `tags: []`.

A subject is without roles where its token has no `realm_access.roles` claim or `null` in it. A claim of `[]` is an
empty list of roles instead, and `CONTAINS ANY` with it on the right is false. A subject is without scopes where the
`scope` claim of its token is absent, `null`, or empty: `subject.scopes IS EMPTY` and `subject.scopes IS NOT EMPTY` then
fail, as they do over the roles of a subject without roles.

Where the `resource` of a request is `null` as a whole, the resource itself and every attribute of it are absent, as an
attribute that a resource does not have is. A comparison over them is false under every operator other than `IS NULL`,
the negated ones included: `resource CONTAINS 'v'`, `resource NOT CONTAINS 'v'`, and `resource IS NOT NULL` are all
false, also beside a source that failed.

The word `null` in a comparison reads the attribute of the resource named `null`. Where the resource has no such
attribute, or it is `null` or `[]`, `resource.x == null` and `resource.x != null` are both false. To test for a missing
value, write `resource.x IS NULL` or `resource.x IS NOT NULL`. On the right of `MATCH` and `NOT MATCH`, `null` is the
text of the pattern.

A rule with no `effect` counts as `NOT_APPLICABLE`: it neither permits nor denies, so under `PERMIT_UNLESS_DENY` the
resource it was written to deny is allowed. The internal `/health` lists each such rule under the tenant's `warnings`.
The load that finds it logs it once, and a later load logs it again only where a policy or a rule with no ID is
inserted before it.

### A DENY rule that empties a list

A `DENY` rule can make `check/filter` answer `DENY`, so that the application shows an empty list, or can remove rows
that no rule denies. The load warns of a rule in the three cases below. Other filters can be `DENY` without a warning,
such as one whose `DENY` predicate has an operator that the agent cannot negate; the `debug` line of the decision gives
the reason of such an answer.

The `DENY` rule has no predicate, such as `rsqlPredicate`, and its target or its condition reads an attribute of the
resource or a [PIP that depends on the resource](#a-pip-that-depends-on-the-resource), or holds `subject allowed` or
`subject denied`: the agent knows that the rule may deny some rows, and not which.

```text
policies: tenant default: set "s" > policy "p" > rule "r": the DENY rule depends on the resource and has no predicate, so check/filter can answer DENY because of the DENY rule, whatever dialect the client reads
```

To keep the other rows in the list, give the rule a predicate that selects the rows it denies. A predicate removes the
warning but does not keep the rows in three cases:

- The target of a policy or a set above the rule reads an attribute of the resource. Move that comparison to the target
  of the rule.
- The condition of the rule, or the target of a policy or a set above it, reads a PIP that depends on the resource.
  [Write the comparison without that PIP](#a-pip-that-depends-on-the-resource).
- The condition of the rule holds `subject allowed` or `subject denied`, and the decision it asks for depends on the
  resource. Write the comparisons with the resource that decide it into the condition instead.

The `DENY` rule has a predicate, but not in a dialect in which another rule has one. The agent then has no condition in
that dialect that leaves the denied rows out, so the filter in that dialect holds only the rows that another part of the
policy set allows. Where nothing else allows rows in it, the whole answer is `DENY`, also for a client that reads another
dialect. The five dialects are `rsqlPredicate`, `sqlPredicate`, `mongodbPredicate`, `predicate`, and `customPredicate`.

```text
policies: tenant default: set "s" > policy "p" > rule "r": the DENY rule lacks sqlPredicate, and the rule set "s" > policy "p" > rule "a" has such a predicate, so the list of a client that reads one of these dialects can lack rows because of the DENY rule, and check/filter can answer DENY to the clients of every dialect if nothing else leaves rows in such a dialect
```

Give the `DENY` rule a predicate in each dialect that the warning names, or remove that dialect from the other rules if
no client reads it. The warning names one other rule, and more rules can have the same dialect. When a filter is `DENY`
for this reason, the `debug` line of the decision names the fields of the answer that cannot be written and, for each of
them, at most one `ALLOW` and one `DENY` rule whose missing predicate causes it:

```text
decision path=authorize tenant=default result=DENY reason="the filter cannot be written in sqlFilterCondition: the DENY rule set \"s\" > policy \"p\" > rule \"r\" has no sqlPredicate"
```

More rules than these two can lack a predicate, so after you add it, the next reason can name others. The reason names no
rule where a predicate in that dialect would not help, such as where the `rsqlPredicate` of the `DENY` rule compares with
`=like=`, which has no negation, or where the target of a policy that can deny reads the resource.

An `ALLOW` rule has a predicate, but not in a dialect in which a `DENY` rule has one, such as an `ALLOW` rule with
`rsqlPredicate` beside a `DENY` rule with `rsqlPredicate` and `sqlPredicate`. Where the `DENY` rule can apply to the
request and nothing allows rows in that dialect, the whole answer is `DENY`, also where the combining algorithm gives the
`DENY` rule no effect.

```text
policies: tenant default: set "s" > policy "p" > rule "a": the ALLOW rule lacks sqlPredicate, which the DENY rule set "s" > policy "p" > rule "r" has, so check/filter can answer DENY to the clients of every dialect because of the ALLOW rule
```

Give the `ALLOW` rule a predicate in each dialect that the warning names, or remove that dialect from the `DENY` rules if
no client reads it. The warning names one `DENY` rule for each dialect, and others can have it too.

The load warns of a `DENY` rule where a policy or a set above it is `PERMIT_UNLESS_DENY`, which allows every row that
nothing denies, or is `DENY_OVERRIDES` and holds something else that can allow rows. It does not warn of an `ALLOW` rule
below a `PERMIT_UNLESS_DENY` policy or set, nor where the smallest policy or set that holds both rules also holds one of
these:

- an `ALLOW` rule with a predicate in the missing dialect;
- an `ALLOW` rule without a predicate that applies wherever the named rule does;
- a `PERMIT_UNLESS_DENY` policy or set.

The load evaluates no condition for this, so a rule that it names may leave the answer as it is for some subjects, or for
all, and an answer can be `DENY` without a warning where one of these three gives the subject no rows. The warning changes
no decision. The internal `/health` lists each such rule under the tenant's `warnings`. The load that finds it logs it
once, and a later load logs it again only where a policy or a rule with no ID is inserted before it. A change of the other
rule or of the dialects that the warning names does not log it again; `/health` shows the current ones.

## Limits

The agent bounds what one request, one source call, and one pull may cost, and what it writes about them. Of the limits
in the tables, only the wait for a source has a setting, `AUTHZ_PIP_TIMEOUT`. The limits fall into groups by what they
protect. The bodies, the limits on a value, and the memory of the answers bound the memory one decision request takes.
The other limits bound how long a client holds a connection, the time of a decision, the shape of what the agent reads,
the pull, and the text it writes.

**A request.** The body bounds the memory of the decoded request: a body of many small objects takes up to about 60
times its size once decoded. The agent checks the values of all items in a bulk request before deciding any item.
It builds the records for those decisions a few items at a time. The index of a list that a condition compares stays
for the whole request, so a list that several items compare is indexed once. The answer of a comparison stays as long,
except for a comparison with a value of a pass of `iterate` in a bulk request: the answer for a value of the resource
stays until the operations on that resource are decided, and the answer for the operation or the type is not kept.

| Limit | Value | Over the limit | Constant |
| --- | --- | --- | --- |
| Body of a request to either port on the wire, and the body of a public check route other than `check/filter` after each decompression step | 4 MiB | 413 before JSON parsing | `components/authz-agent.maxRequestBody` |
| Codings `Content-Encoding` lists for a public check route that reads the body. The agent decodes `gzip`, `deflate` and `br`, listed in the order they were applied; `identity` is accepted and does not count | 2 | 400, also for a coding the agent does not decode, and for a body a coding cannot be undone from. Other routes ignore the header | `components/authz-agent/internal/server.maxContentCodings` |
| UTF-8 bytes of each dialect of the answer to a filter, and of the compact JSON of `customFilterCondition` | 1 MiB | `check/filter` answers `DENY` for the whole filter, counted under `authz_agent_filters_refused_total`: [The size of a filter](#the-size-of-a-filter) | `internal/regogen.maxFilterBytes` |
| Decisions one check request asks for | 1000 | 400: [The limit on the items of a request](#the-limit-on-the-items-of-a-request) | `components/authz-agent/internal/legacy.maxItems` |
| Bytes of the ids of a `bulk/operations` request, each id in UTF-8 counted once for each operation of its item or entry | 1 MiB | 400 before any item is decided: [The limit on the items of a request](#the-limit-on-the-items-of-a-request) | `components/authz-agent/internal/legacy.maxOperationIDBytes` |
| Items of one request the agent decides at a time | 4 | Further items wait: [How long a request waits for a PIP](#how-long-a-request-waits-for-a-pip) | `components/authz-agent/internal/snapshot.defaultBulkWorkers` |

**A connection.** These limits bound how long a client that stalls holds a connection to either port and its memory. The
body takes up to 4 MiB as soon as the headers have arrived, before the agent checks a token. The time the agent takes to
decide counts toward none of them.

| Limit | Value | Over the limit | Constant |
| --- | --- | --- | --- |
| Time a request takes to arrive, from the opening of the connection or, on a connection kept open, from the first byte of the request, to the end of the body | 5 s | 408 before any token is checked, and the agent closes the connection | `components/authz-agent.requestReadTimeout` |
| Time a connection stays open between two requests. A client that keeps connections in a pool should drop an idle one sooner, or a request it sends as the agent closes the connection fails | 120 s | The agent closes the connection without an answer | `components/authz-agent.connectionIdleTimeout` |
| Time a client takes to read an answer, from the moment the agent has it ready | 5 s | The agent closes the connection, and the rest of the answer is lost | `components/authz-agent.responseWriteTimeout` |

The time to read an answer covers the whole answer, so a large one needs a fast reader. A `check/filter` answer has five
fields for a condition, each up to 1 MiB before JSON escaping. A client has to read an answer that fills all five at
about 1 MiB per second or faster. A client that is cut off gets a body shorter than its `Content-Length`.

**A value a condition reads.** The three limits bound the record the agent builds of each value it compares, wherever
the value comes from: the request body, a token claim, a header, the roles of the token, the permissions of the
MAPPING tables, the answer of a PIP or of the entitlements service, or one pass of the permission scope. They bound a
value of the request that such a source takes too, in its call or as a key of the MAPPING tables.

| Limit | Value | Over the limit | Constant |
| --- | --- | --- | --- |
| Elements of one value, counted at every level of nesting; bytes of each string, member key, and number in it; bytes of all of them | 10000; 65536 bytes; 1 MiB | 400 for a value the request carries; the source fails for a value a source gives, counted under `authz_agent_pip_answers_refused_total` with the reason `too_big_value`: [The limits on the size of a value](#the-limits-on-the-size-of-a-value) | `internal/regogen.maxValueElements`, `internal/regogen.maxTextBytes`, `internal/regogen.maxValueText` |

**The answers of the sources.** A source is a PIP, the entitlements service, or the permission scope service. The
body of a response bounds one answer, and the memory of one request bounds how many answers and records it keeps.

| Limit | Value | Over the limit | Constant |
| --- | --- | --- | --- |
| Body of a response of a source | 2 MiB | The source fails, with the outcome `too_big` | `internal/regobuiltins.maxResponseBody` |
| Memory of the answers one decision request keeps, and of the records the agent derives from them, the passes of the permission scope included | 128 MiB | The source whose answer or record would take the sum past the limit fails for this request, with the outcome `too_big` or the refusal `too_big_record`; what was kept before it stands: [The memory of the answers of a request](#the-memory-of-the-answers-of-a-request) | `internal/regobuiltins.maxRequestDecoded` |
| Policies of one answer of the permission scope, each one pass of every iterate. The body of 2 MiB comes first where the policies take over about 200 bytes each | 10000 | The permission scope fails, with the outcome `too_big`, so an iterate over it fails, and the agent writes a warning | `internal/regogen.maxScopePasses` |
| Wait for one call of a source | 2 s | The source fails; `AUTHZ_PIP_TIMEOUT` sets the wait, 1 second or more: [How long a request waits for a PIP](#how-long-a-request-waits-for-a-pip) | `internal/regobuiltins.DefaultTimeout` |
| Redirects one call follows: of a source, the policy source, or tenant-manager | 5 | The call fails with `more than <n> redirects`, `<n>` being this limit: [Status codes and redirects of a PIP](#status-codes-and-redirects-of-a-pip) | `internal/httpclient.MaxRedirects` |

**The work of evaluating.** These limits bound the time of a decision, not its memory.

| Limit | Value | Over the limit | Constant |
| --- | --- | --- | --- |
| Steps of looking a value up among the elements of a list on the left of `IS SUBSET` or `IS NOT SUBSET` whose right side can change while the list stays the same | 16 | 400 for a value the request carries; the source fails for a value a source gives, counted under `authz_agent_pip_answers_refused_total` with the reason `index`: [The limit on looking up spellings of one number](#the-limit-on-looking-up-spellings-of-one-number) | `internal/regogen.maxLookup` |
| Work of one jsonPath selection over the resource or the answer of a PIP: a multiple of the weight of the document, one for each value plus the length of each string, member key, and number, and an amount added to it | 4; 4096 | The path reads as a failed source, so a resource whose decision depends on it is denied with a reason that starts with `PIP resolution failed`. A PIP whose `requestAttributes` read it is not called. A PIP whose answer it reads fails, counted under `authz_agent_pip_answers_refused_total` with the reason `too_big_value` | `internal/jsonpath.budgetFactor`, `internal/jsonpath.budgetFloor` |

**The shape of what the agent reads.** These limits refuse a document nested too deep to be a real one.

| Limit | Value | Over the limit | Constant |
| --- | --- | --- | --- |
| Levels of nested lists and objects in a JSON value: the entire body of a check request, the answer of a source, or the groups of the `rsqlPredicate` or `mongodbPredicate` of a rule | 10000 | 400 with the message that lists the rules of a readable body, for a request; the source fails, with the outcome `body`, for an answer; a predicate is refused as one that does not parse | `internal/jsonvalue.MaxDepth` |
| Levels of the decisions that `subject allowed` and `subject denied` ask for, the decision a request asks for being at level 0 and a decision that such a condition asks for being one level deeper than the decision that reads it <!-- ADR-0098 R32 --> | 5 | The operator gives an unknown value, so a resource whose answer depends on it is denied: [Parts the agent cannot evaluate](#parts-the-agent-cannot-evaluate) | `internal/regogen.maxAccessLevel` |
| Levels of nested policy sets, a top-level set being at level 1 <!-- ADR-0100 R14 --> | 8 | The tenant is rejected whole: [The depth of policy sets](#the-depth-of-policy-sets) | `internal/policyir.MaxSetDepth` |

**The pull, the default tenant, and the stop.** These limits bound the work outside a decision request.

| Limit | Value | Over the limit | Constant |
| --- | --- | --- | --- |
| Body of one response of the policy source, `policySets` or `pips` | 32 MiB | The pull fails, and every tenant keeps its snapshot: [The size of a policy source response](#the-size-of-a-policy-source-response) | `components/authz-agent/internal/pull.maxSourceBody` |
| Wait for one response of the policy source | 30 s | The pull fails, and every tenant keeps its snapshot | `components/authz-agent/internal/pull.DefaultHTTPTimeout` |
| Time a stopping agent waits for the requests in flight, on both ports together <!-- ADR-0101 R31 --> | 10 s | The connection of a request still running is closed without an answer: [How long a request waits for a PIP](#how-long-a-request-waits-for-a-pip) | `components/authz-agent.shutdownTimeout` |
| Wait for one attempt to resolve `AUTHZ_DEFAULT_TENANT` in tenant-manager, the wait for the agent's first token included | 5 s | The attempt fails and is retried, and `/ready` answers 503 until one succeeds | `internal/tenant.requestTimeout` |
| Pause between two attempts to resolve `AUTHZ_DEFAULT_TENANT` | 10 s | The pause starts at 1 s and doubles after each failed attempt up to this value | `internal/tenant.maxRetryDelay` |
| 200 answer of tenant-manager to the lookup of `AUTHZ_DEFAULT_TENANT` | 1024 bytes | A longer answer is not a tenant ID, and `/ready` answers 503 until an attempt succeeds | `internal/tenant.maxResponseBytes` |
| Tenant ID that tenant-manager answers for `AUTHZ_DEFAULT_TENANT` | 128 bytes | A longer ID fails the attempt, and `/ready` answers 503 until one succeeds | `internal/tenant.maxIDBytes` |

**The signing keys.** These limits bound the requests to the providers, which any caller can cause with a token that
names a new realm or key.

| Limit | Value | Over the limit | Constant |
| --- | --- | --- | --- |
| Wait for one response with the keys of a provider or a realm | 5 s | The load fails, and the keys loaded before stay | `internal/token/keys.DefaultHTTPTimeout` |
| Body of that response <!-- ADR-0091 R80 --> | 1 MiB | The load fails, and the keys loaded before stay | `internal/token/keys.maxResponseBytes` |
| Pause between two attempts to load keys that the agent needs to become ready <!-- ADR-0091 R19 --> | 10 s | The pause starts at 1 s and doubles after each failed attempt up to this value | `internal/token/keys.maxRetryDelay` |
| Loads that tokens start within a minute, over all the realms of one provider. One realm loads at most once a minute this way <!-- ADR-0091 R33 --> <!-- ADR-0091 R31 --> | 10 | 503 for a token whose key the agent does not hold | `internal/token/keys.maxLoadsPerMinute` |
| Realms whose keys the agent holds. A realm that never gave a key leaves after a minute <!-- ADR-0091 R34 --> <!-- ADR-0091 R35 --> | 1000 | 503 for a token of another realm | `internal/token/keys.defaultMaxRealms` |
| Name of a realm in the `iss` of a token <!-- ADR-0104 R20 --> | 255 bytes | The token is refused with `TOKEN_ISSUER_UNKNOWN`; in `readinessRealms`, the name stops the start | `internal/token/keys.maxRealmNameBytes` |
| Time a request waits for the keys of one token <!-- ADR-0091 R71 --> | 3 s | 503, while the load goes on for the next request | `internal/token/keys.DefaultReloadWait` |

**Text the agent cuts, and warnings it limits.** These limits bound what a response, a reason, or the log quotes, and
how often the agent warns. Nothing fails over them.

| Limit | Value | Over the limit | Constant |
| --- | --- | --- | --- |
| A condition, a jsonPath, or an error that a reason or a form quotes, and a reason in the `debug` line of a decision | 512 bytes | The start and the end are kept, with ` … ` between them | `internal/policyir.maxExcerpt` |
| The reason of a failure, the text of a form, one value that a line of the log quotes, its characters escaped, or the message of a platform library | 4096 bytes | The start and end remain, with ` … ` between them | `internal/policyir.MaxText` |
| An ID or a name in `/health` or in a warning of a load | 64 bytes | The rest is left out, and `…` follows. Where a failure names a MAPPING PIP or a key of its table, ` (sha256 ` and the first 8 hex digits of the SHA-256 of the whole name or key follow, more digits where two faults would still read the same, so two of them the cut makes equal stay apart | `internal/policyir.maxQuoted` |
| Body of a policy source answer other than 2xx that the error of the pull quotes | 256 bytes | The rest is left out, and `and more` follows the quote | `components/authz-agent/internal/pull.maxErrorBody` |
| A url in a warning of a PIP, or the origin of a redirect in a warning or an error | 256 bytes | The rest is left out, and `...` follows the url | `internal/httpclient.MaxURLText` |
| Keys of a provider that a warning about skipped keys describes | 5 | The others are counted, as in `2 more skipped keys` | `internal/token/keys.maxListedSkippedKeys` |
| Characters of the `Location` of a redirect from the token endpoint of the client credentials, in the warning that refuses the redirect | 200 | The rest is left out, and `...` follows the quoted `Location` | `components/authz-agent/internal/m2m.maxLocationRunes` |
| Characters of the cause of a failed request for the keys of a provider, and of each field of a skipped key, in the warning about it | 200 | The rest is left out, and `...` follows the quoted text | `internal/token/keys.maxQuotedRunes` |
| Characters of the parser error of a key that cannot be parsed, in the warning about skipped keys | 400 | The rest is left out, and `...` follows the quoted error | `internal/token/keys.maxParserErrorRunes` |
| Spellings of equal elements that the 400 of a lookup names | 4 | The others are counted, as in `and 12 more` | `internal/regogen.maxNamedElements` |
| Bytes of each spelling that the 400 of a lookup quotes | 40 bytes | The start and end remain, with `…` between them | `internal/regogen.maxElementText` |
| PIPs whose failures the agent warns of, and the warnings it writes once, counted together: of followed redirects, refused urls, and refused `requestAttributes` | 1024 each | A new PIP or a new warning writes no line; the counters still count | `internal/regobuiltins.maxWarned` |
| Distinct reasons of denials that the `debug` line of one request quotes | 4 | The others are counted, as in `and 2 more` | `components/authz-agent/internal/server.maxLoggedReasons` |
| Time between two warnings of one PIP that fails the same way | 60 s | The warning waits for the first call after the interval | `internal/regobuiltins.recordInterval` |
| Time between two warnings of one tenant about a filter over its size limit | 60 s | The warning waits for the first such filter after the interval; the counter still counts | `components/authz-agent/internal/snapshot.filterWarnInterval` |
| Ways of failing of one PIP that get an interval of their own | 8 | The further ways share one interval | `internal/regobuiltins.maxWays` |

A value with two or more limits lists them in the order of their constants, separated by `;`.

A size in MiB is 1048576 bytes. The length of a condition, of a jsonPath, and of a policy, and the number of tenants,
sets, policies, and PIPs, and the number of source calls one request makes are not limited, other than by the size of a
policy source response.

Two kinds of limit stay outside the tables. The request line and the headers of a request to either port fit in 10240
bytes, the default of the server library, which `HTTP_BUFFER_HEADER_MAX_SIZE` changes; a longer header is answered 431.
The limits of the call for the M2M token are not listed here.

### The size of a policy source response

An answer of `/access/v3/config/policySets` or `/access/v3/config/pips` over 32 MiB (33554432 bytes) fails the pull. No
setting raises the limit, and the error says so, with `<document>` either `policySets` or `pips`:

```text
fetch <document>: <url>: the response body exceeds 32 MiB (33554432 bytes), the limit of one policy source response. The limit bounds the memory one pull holds for one document, and no setting raises it. Report to the maintainers of the agent that the <document> of all tenants together exceed it
```

### The depth of policy sets

A tenant whose policy sets nest more than 8 levels deep, a top-level set being at level 1, is rejected whole, for
check/resource and check/filter alike: it keeps its previous snapshot, or is not ready if it has none, and `/health`
names the first set at level 9 with the form `nested-sets` and the text `a set at depth 9, deeper than 8`. The
legacy service evaluates sets at any depth; flatten such a tenant's sets to 8 levels or fewer.

### The limit on looking up spellings of one number

The limit applies to a list on the left of `IS SUBSET` or `IS NOT SUBSET` when the value on the right can change while
the list stays the same. Three things change: the item of a bulk request, with its resource, its resource type, and the
answers of the PIPs whose calls send the resource; the operation; and the pass of the permission scope. The condition
decides this, so a request for one resource and one operation has the limit too.

A list is over the limit when so many of its elements can equal one value that looking the value up among them would
take more than 16 steps. Such elements are the numbers `"1"`, `"1.0"`, and `"01"` written as strings, a list and the
string that spells it, such as `["a"]` and `"[a]"`, lists whose strings differ only in case, such as `["a"]` and
`["A"]`, which the string `"[a]"` equals, or lists of one object whose members come in other orders. Sixteen such
elements equal to one number reach the limit, whether they are all strings or one of them is the number itself. A
repeated element counts once, and so do two strings that differ only in case, such as `"0e1"` and `"0E1"`.

The source of the list decides the answer:

| List on the left | Value on the right | Over the limit |
| --- | --- | --- |
| A token claim or a header, read through a TOKEN PIP, a HEADER PIP, or a built-in subject attribute | A value that changes with the item, the operation, or the pass | 400 |
| A value of the resource | The operation or a pass | 400 |
| A pass of the permission scope | A value that changes with the item, or the operation | The permission scope fails for the request |
| The answer of a PIP whose call sends the resource | A value that changes with the item, the operation, or the pass | The PIP fails for the resources that this answer belongs to |
| A permission of the MAPPING tables, an entitlement, or the answer of another GENERAL or FILTERED PIP | A value that changes with the item, the operation, or the pass | The source fails for the resources whose policies make this comparison |

A list has no such limit against a literal, against a value that changes only together with it, on the right of
`IS SUBSET`, and under any other operator. A value of the resource changes together with the other values of the same
resource and with the answers of the PIPs whose calls send it. Such an answer on the left has the limit against a value
of the same resource too, because the calls of other items can get the same answer.

The 400 answers `check/resource` in each version and bulk form, where it refuses the whole request, and `check/filter`,
where a condition can compare a token claim or a header with the resource, the operation, the resource type, a pass, or
the answer of a PIP whose call sends the resource. The agent logs it at `debug`, as it does a malformed body. The
`message` names the operand and up to four of the spellings that compare equal, each once and cut to 40 bytes, then the
count of the other spellings, as in
`the value of subject.t, whose elements "1", "1.0", "01", "1e0", and 12 more compare equal to one value:`, and goes on
with:

```text
a list holds too many elements that are equal and written differently, such as the numbers "1", "1.0", and "01" written as strings, or a list and the string that spells it, such as ["a"] and "[a]", so looking a value up among its elements would take more than 16 steps; the limit keeps the cost of a request linear in its size, and writing equal elements the same way, such as "1" everywhere, stays below it
```

A list whose equal elements are written the same way stays far below the limit.

A source that fails over the limit reads as a call that failed: a resource whose decision depends on it is denied with
a reason that starts with `PIP resolution failed`, and the other resources of a bulk request are decided as usual.

### The limits on the size of a value

A value that a condition reads holds at most 10000 elements: the elements of its lists and the members of its objects,
counted at every level of nesting, so `[{"k": [1, 2]}]` holds four. Each string, member key, and number in it is at
most 64 KiB long, and all of them together at most 1 MiB, counted in bytes. A list of 10000 UUIDs uses about 360 KB
of the 1 MiB. Comparing values can take much more memory than their text. With every index in use, a list of 10000
distinct numeric strings such as `"0.0"` through `"9999.0"` kept about 6 MiB in a measurement of one record, its Rego
value, and its indexes. Each value a condition reads can cost that much. The same limits apply to the roles of the token when a
simplified policy names a role and when a condition reads `subject.roles`.

A value the request carries over any of the limits, in the body, a token claim, or a header, fails the request with 400,
as a malformed body does, and one such item refuses a whole bulk request. That includes a value that no condition
compares, where a source that a condition or a target reads takes it: a value that the call of a GENERAL or FILTERED PIP
sends in `requestAttributes`, in the `url`, or in a header that its `headers` list; the `subject.id` in the call of the
entitlements or the permission scope service; and an attribute that a key of the MAPPING tables names. The agent answers
before it calls any source. A value that no call sends does not count, such as one of a PIP that the agent does not call
for an anonymous subject. A value that only a predicate of `check/filter` takes, itself or through the call of a PIP,
does not refuse the request either: the answer is `DENY`, and the PIP is not called.
The `message` of the response names the operand, as in:

```text
the value of resource.b holds more than 10000 elements, counting the elements of nested lists and the members of objects; the limit bounds the memory that comparing a value takes
```

or, for a string, a member key, or a number of more than 64 KiB:

```text
the value of resource.b holds a string, a member key, or a number of more than 65536 bytes; the limit bounds the memory that comparing a value takes
```

or, for more than 1 MiB of strings, member keys, and numbers in all:

```text
the value of resource.b holds more than 1 MiB (1048576 bytes) of strings, member keys, and numbers in all, counting those of nested lists and objects; the limit bounds the memory that comparing a value takes
```

For an oversized value in a bulk item, the message starts with its zero-based position, such as `bulk item 1:`
followed by a space.
All operations of one item have the same position. A value shared by the whole request, such as the `type` of a v2
`bulk/operations` body, has no item number.

A value a source gives over a limit does not fail the request: the condition reads its source as failed, as it does a
value too big to look up
([The limit on looking up spellings of one number](#the-limit-on-looking-up-spellings-of-one-number)). The refusal
counts under `authz_agent_pip_answers_refused_total` with the reason `too_big_value`, and writes a warning that names
the limit.

The agent checks the `defaultValue` of a HEADER or TOKEN PIP at load. If it exceeds a size or lookup limit, the
internal `/health` lists the fault. A default over a size limit fails the source whenever the request uses that default, and a PIP
whose `requestAttributes` read it is not called. If the default exceeds just the lookup limit, only items that need the lookup see a failure. For example,
a bulk operation that checks only `IS NOT NULL` can still use the default when another operation compares it by
`IS SUBSET`. An explicit header or claim within the limits still works. The fault names the limit. To restore the
fallback, shorten the default in the declaration, or, over the lookup limit, write its equal elements the same way.

### The size of a filter

`check/filter` allows up to 1 MiB of UTF-8 text for each dialect of the combined filter, with the values of its
placeholders in place. Two dialects can each use the full 1 MiB. The same limit applies separately to the compact JSON
of `customFilterCondition`. If any one limit is exceeded, the result is `DENY` for the whole
filter. The agent never returns a truncated condition. The response is the one a policy's `DENY` gives. For the
operator, `authz_agent_filters_refused_total` counts such answers by `tenant`, the `debug` line of the request carries
the reason, and a warning names the tenant and the limit, at most once per interval ([Limits](#limits)):

```text
policies: tenant default: check/filter answers DENY in place of the rows the policies allow: the filter text exceeds 1 MiB (1048576 bytes); the limit bounds the memory of the answer, so shorten the predicates of the tenant's policies, or make the claims and PIPs they read hold fewer or shorter values; authz_agent_filters_refused_total counts such answers
```

A predicate that the answer leaves out, such as one beside a rule that allows every row, does not count.

### The memory of the answers of a request

The agent estimates the memory an answer will occupy before decoding it. The estimate includes the body text,
decoded strings and numbers, the objects and their members, and the lists and their elements. It reserves space for
unused list capacity too. A single response within the 2 MiB body limit can exceed the 128 MiB memory budget,
particularly a list of many small objects. The agent counts equal bodies once, even during decoding. A body that
the budget refuses costs nothing. A body that fails to decode counts only its text.

The call whose body takes the sum past 128 MiB fails its source for this decision request, with the outcome `too_big`,
and the answers kept before it stand. Of several calls made at once, the one that fails is the one that reserves its
estimate when too little of the limit is left, which depends on when each call ends reading its body, not on the order
in which the bodies arrive. While a body is decoded it counts its whole estimate, so a call of a different body read in
that time can fail where it would fit once the decoding fails.

The records the agent derives from the answers count too, once for each answer and way of reading it, however many items
of a bulk request read it; items that build one record at the same time decide once whether it fits. A record that would
take the sum past the limit fails its source for each item that reads it, counts under
`authz_agent_pip_answers_refused_total` with the reason `too_big_record` once for each call whose answer it is, and
writes a warning. The record of a call that failed holds no value and takes none of the limit.

The records of the passes of the permission scope count once for the request, however many items of a bulk request read
them.
Where they do not fit, the permission scope fails for the request, so an iterate over it fails, and the refusal counts
under `too_big_record` with the PIP `subject.permissionScope`.

### The limit on the items of a request

A check request asks for at most 1000 decisions: one for each element of a `check/resource/bulk` body, or one for each
operation of every item or entry of a `bulk/operations` body. The agent answers a request over the limit with 400 before
it decides any item, and its `message` reads:

```text
The request asks for more than 1000 decisions: one for each element of a check/resource/bulk body, or one for each operation of every item or entry of a bulk/operations body. The limit bounds the memory and the time one request takes; split the request into requests of at most 1000 decisions.
```

A `bulk/operations` answer repeats the `id` of an item for each of its operations that is allowed. The agent therefore
counts the UTF-8 bytes of each `id` once for each operation of its item or entry, and answers a request whose sum is over
1 MiB (1048576 bytes) with 400 before it decides any item. Its `message` reads:

```text
The ids of the request take more than 1048576 bytes when each id is counted once for each operation of its item or entry, and the answer repeats an id for each operation it allows. Shorten the ids, or split the request.
```

## Trusting a private CA

The agent trusts the PEM certificates in `.crt`, `.cer`, and `.pem` files under `/tmp/cert` in its container, in
addition to the public CAs of its image, for every HTTPS server it calls, such as the identity provider, the policy
source, and the PIPs. The
[entrypoint](https://github.com/Netcracker/qubership-core-base-images/blob/ba89b2d078bc9ba12b2953a9d7bd14aaa997ecad/images/entrypoint.sh#L62-L75)
of the base image, `qubership-core-base`, adds those certificates to the system trust store before it starts the agent
([ADR-0106](../../docs/decisions/20261123-authz-agent-adr-0106-trust-a-private-ca-through-the-system-roots.md)).

A key whose name has none of those three suffixes adds nothing. A file with one of those suffixes that holds no PEM
certificate, such as a certificate in DER, is skipped and adds nothing; the entrypoint logs
`Error process certificates file <path>: invalid certificates file data format.` and starts the agent without it.
Neither the image nor the chart sets `SSL_CERT_FILE` or `SSL_CERT_DIR` (ADR-0106 R5).

On Kubernetes, the chart mounts two sources at `/tmp/cert`:

- The cluster CA, which signs the certificate of the Kubernetes API server, as `kube-root-ca.crt` (ADR-0106 R2). It
  comes from the ConfigMap `kube-root-ca.crt`, which Kubernetes keeps in every namespace. After a change of the cluster
  CA, recreate the Pod.
- Each key of the Secret that the value [`SSL_SECRET`](../../helm-templates/authz-agent/values.yaml) names, if it is set
  (ADR-0106 R4). The cluster CA takes the place of a key called `kube-root-ca.crt`.

The platform's deployer adds the CAs of the environment to the Secret `defaultsslcertificate` and sets `SSL_SECRET` to
it, unless the environment names another Secret. The deployer also passes the MD5 of the certificates in that Secret in
`CERTIFICATE_BUNDLE_MD5SUM`, and an upgrade of the agent that passes a new MD5 recreates its Pods so they trust the new
certificates (ADR-0106 R7). A Helm install without the deployer leaves `SSL_SECRET` empty. To give such an install a
private CA:

1. Create a Secret in the agent's namespace that holds the CA certificate in PEM under a key ending in `.crt`, `.cer`,
   or `.pem`:

   ```bash
   kubectl create secret generic corporate-ca --from-file=corporate-ca.crt
   ```

2. Set `SSL_SECRET` to the name of that Secret, `corporate-ca` here.
3. After you add, replace, or remove a certificate in the Secret, recreate the Pod, for example with
   `kubectl rollout restart deployment/authz-agent`. A restart of the container in a running Pod can leave a removed
   certificate trusted: the base image's entrypoint never deletes the copies it writes into the `emptyDir` volume, and a
   restart keeps that volume.

A value of `SSL_SECRET` that names no Secret in the agent's namespace keeps the Pod in `ContainerCreating` with the
event `MountVolume.SetUp failed for volume "tmp-cert" : secret "<name>" not found`.

## Stopping the agent

A stop takes up to `SIGTERM_EXIT_DELAY` seconds, 10 by default, plus 10 seconds, so its grace period has to be longer
than that. The 30 seconds Kubernetes gives a Pod by default are enough. When the grace period runs out first, the
container gets `SIGKILL` and exits with code 137, while the entrypoint is still waiting or the agent is still finishing
requests.

On `SIGTERM`, the entrypoint of the base image waits `SIGTERM_EXIT_DELAY` seconds before it passes the signal on, which
gives a Kubernetes Service time to stop sending requests to the Pod. The agent then takes up to 10 seconds to finish the
requests in flight. Where nothing has to stop routing requests to the agent first, as on the SVT Compose stand, set
`SIGTERM_EXIT_DELAY` to `0` in the container's environment. The chart does not set `SIGTERM_EXIT_DELAY`, so a Pod waits
the default 10 seconds.

## Running it

Without Kubernetes, the agent runs under Docker: [`deploy/docker`](../../deploy/docker/README.md) holds a Compose
example and its steps.

On a kind cluster:

```bash
make e2e           # cluster, images, test stand, charts, runtime suite
make parity        # the parity replay in its own namespace
```

Both suites gate the service in CI: the runtime suite in `Kind end-to-end` and
`Docker end-to-end`, the parity replay in `Parity on kind`.
