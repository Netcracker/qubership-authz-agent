# Have the agent check its own settings, whether or not the chart renders them

## Status

Proposed

<!-- markdownlint-disable-next-line MD001 -->
#### Owner

kichasov

#### Participants and approvers

- The project architect (`mr-joom`) approves this record and decides O1.
- The Netcracker/qubership-authz-agent maintainers (kichasov).

#### Related ADRs

- [authz-agent-ADR-0091: Verify tokens before policy evaluation against the keys of trusted issuers](20261029-authz-agent-adr-0091-verify-tokens-before-policy-evaluation.md):
  the term stops the start; ADR-0091 R64, the removal of `AUTHZ_JWKS_BOOTSTRAP_REQUIRED`; and ADR-0091 R78,
  `IDENTITY_PROVIDER_URL`, which the agent does not read.
- [authz-agent-ADR-0092: Accept any verified token in Authorization and limit a caller that is not M2M to its tenant](20261029-authz-agent-adr-0092-tokens-in-authorization.md):
  ADR-0092 R15 as [#338](https://github.com/Netcracker/qubership-authz-agent/pull/338) narrows it: what `M2M_AUTH_MODE`
  changes in the tokens the agent accepts and in whether the agent starts.
- [authz-agent-ADR-0093: Take the tenant of a decision from the verified user token, then from the request](20261029-authz-agent-adr-0093-tenant-of-a-decision.md):
  ADR-0093 R11 and R14, the default tenant with and without tenant-manager.
- [authz-agent-ADR-0096: Choose the token the agent sends by `M2M_AUTH_MODE`](20261105-authz-agent-adr-0096-token-the-agent-sends.md):
  ADR-0096 R1, R2, R19, and R20 as [#338](https://github.com/Netcracker/qubership-authz-agent/pull/338) rewrites them:
  `M2M_AUTH_MODE` and the token it chooses for the agent to send, the token endpoint in
  `AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL`, which the chart builds from `IDENTITY_PROVIDER_URL`, and the inputs that the
  agent reads for each value of `M2M_AUTH_MODE` and that the chart passes for each.
- [authz-agent-ADR-0104: Describe the two trusted providers in a fixed directory of provider files](https://github.com/Netcracker/qubership-authz-agent/pull/329),
  proposed in #329: ADR-0104 R21, the refusal of a token whose `iss` matches no provider.
- [authz-agent-ADR-0105: Let an operator override parts of the trusted providers through the Helm chart values](https://github.com/Netcracker/qubership-authz-agent/pull/332),
  proposed in #332: ADR-0105 R3, the provider `identity-provider` that the chart derives from `IDENTITY_PROVIDER_URL`.
- [authz-agent-ADR-0101: Run the agent from its image in a container runtime without Kubernetes](https://github.com/Netcracker/qubership-authz-agent/pull/235),
  proposed in #235: the target where no chart renders the agent variables.

## Context

In Kubernetes the chart deploys one component, the agent, and renders the agent variables. Its values schema checks
their types and ranges, and its template removes a trailing slash from `AUTHZ_PAP_CLIENT_SOURCE_URL`. The chart also
changes two values that it does not normalize. It renders `AUTHZ_JWKS_BOOTSTRAP_REQUIRED` as `false` where
`AUTHZ_TRUSTED_PROVIDERS` is empty, whatever the value given, and ADR-0091 R64 removes that variable. Helm prints an
integer of 1000000 or more from a values file in exponent form, such as `1e+06` for 1000000. Without the chart an
operator sets the same variables directly, on the target of ADR-0101 or in a cluster with manifests of their own. The
chart also builds two inputs of the agent from `IDENTITY_PROVIDER_URL`, which the agent does not read (ADR-0091 R78):
the token endpoint in `AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL` (ADR-0096 R19) and the provider `identity-provider` in the
provider files (ADR-0105 R3). At 5a351ef5 the agent took the default for a value it could not read, and logged nothing.

The platform logger reads an environment variable by its name folded to lower case, with each `_` read as `.`. It takes
its root level from `logging.level.root`, which `LOGGING_LEVEL_ROOT` and `logging_level_root` both set, and where that
is empty from `log.level`, which `LOG_LEVEL` and `log_level` both set. It gives a logger the level in
`logging.level.<name>` of that logger, or in `log.level.package.<name>`, ahead of the root level, and the code of the
agent writes through one logger, `authz-agent`, so `LOGGING_LEVEL_AUTHZ-AGENT` sets the level of every line of that
code. A library in the binary writes through a logger of its own, such as `fiberserver`, at the root level unless a
variable of its own sets its level. A variable whose name folds to a key under `log.level`, such as `LOG_LEVEL_X` or
`LOG_LEVEL_PACKAGE_AUTHZ-AGENT`, leaves `log.level` empty. The logger runs at `info`, with at most a warning, when it
cannot parse the value. The chart renders its values key `LOG_LEVEL` as the variable `LOGGING_LEVEL_ROOT`. The
entrypoint of the base image takes its own log level from `IMAGE_LOG_LEVEL`, and from `LOG_LEVEL` where that is unset.
Releases up to v0.1.0 read a setting through a loader that matches its name without regard to case. The platform's
deployer passes `M2M_AUTH_MODE` to every service of an installation (ADR-0092). Kubernetes gives each container a set of
variables for every Service in its namespace, named after the Service ([Kubernetes
documentation](https://kubernetes.io/docs/concepts/services-networking/service/#environment-variables)), and the chart
names the Service of the agent `authz-agent` by default. authz-policy-admin, the other program of this repository, reads
settings whose names begin with `AUTHZ_POLICY_ADMIN_`.

While ADR-0101 was proposed, it held R2 of this record as its R6 and R20, R3 as its R7, and R4 as its R21. Its R30 made
`LOGGING_LEVEL_ROOT` the one name of the root log level and refused a non-empty `LOG_LEVEL`, the choice that R5
reverses.

## Decision

We will have the agent check the value of every setting it reads, rely on no check or normalization that only the chart
applies, keep every default of the chart other than the address of a service, and refuse a misspelled or retired name in
the prefix `AUTHZ_` and every name of the log level other than `LOG_LEVEL`. We will have the chart pass each values key
that reaches the agent under the name of its environment variable, so that one environment gives the same agent with the
chart and without it.

### Terms

- **Agent variable**: an environment variable that code built into the agent binary from `components/authz-agent` or
  `internal` reads by name, `LOG_LEVEL` included, whatever the values of other agent variables and the files present at
  start. A variable that only a test, the Go runtime, or the standard library reads, such as `GOMEMLIMIT` or
  `HTTPS_PROXY`, is not one, and neither is a variable that R5 refuses, such as `LOGGING_LEVEL_ROOT`.
- **Settings table**: the table of agent variables under `## Configuration` in `components/authz-agent/README.md`, with
  the text of that section that defines the forms and the bounds its rows name.
- **Chart**: the Helm chart in `helm-templates/authz-agent`, its values schema included.
- **Enumerated value**: the value of an agent variable whose row in the settings table accepts only the names of a fixed
  set, such as `M2M_AUTH_MODE` or `LOG_LEVEL`.
- **Service variable**: an environment variable whose name has one of the forms that Kubernetes gives the variables of a
  Service: `<service>_SERVICE_HOST`, `<service>_SERVICE_PORT`, `<service>_SERVICE_PORT_<port name>`, `<service>_PORT`,
  and `<service>_PORT_<port>_<protocol>` followed by nothing, `_PROTO`, `_PORT`, or `_ADDR`. `<service>` and
  `<port name>` are upper-case letters, digits, and `_`; `<port>` is a decimal number; `<protocol>` is `TCP`, `UDP`, or
  `SCTP`.
- **Policy-admin variable**: an environment variable whose name begins with `AUTHZ_POLICY_ADMIN_`.
- **Stops the start**: as ADR-0091 defines it.
- **The agent's token file**, **present at the start**: as ADR-0096 defines them.

### Rules

#### Values

- **R1** (`startup`, `chart`). The agent relies on no check, no default, and no normalization that only the chart
  applies to the value of an agent variable. The agent refuses a value that the chart would refuse, or reads it as its
  row in the settings table states. The agent treats a value that the chart would normalize, such as by removing a
  trailing slash, as it treats the normalized value. Where the chart has a default for an agent variable, the row of the
  variable in the settings table gives the same default, except for an agent variable that R3 governs. A default in the
  values file of the chart is a value that the chart renders.
- **R2** (`startup`, `client`). Before it serves a request, the agent checks the value of every agent variable. A value
  that the row of the variable in the settings table does not accept stops the start, with a message that names the
  variable and the values its row accepts. A variable that its row marks as required, always or under a condition that
  the row names, stops the start when it is unset or empty while it is required, with a message that names it and, where
  a condition requires it, that condition. The agent reads an integer as decimal digits with an optional sign, a boolean
  as `true` or `false` alone, without regard to case, and an enumerated value without regard to case. An unset agent
  variable that is not required, and an empty integer, boolean, or enumerated value that is not required, takes the
  default of its row, or does what the row says where the row gives no default. Any other empty value does what its row
  says.
- **R3** (`startup`, `client`). The settings table gives an empty default to every agent variable that holds the address
  of a service the agent calls, `AUTHZ_TENANT_MANAGER_URL` included.
- **R4** (`startup`, `client`). The settings table has a row for each agent variable; a row may name several variables.
  A row gives the type and the values or the range accepted, itself or by naming a form that the settings table defines
  once. It gives the default, or, where the variable has none, what the agent does without a value. It says whether the
  variable is required: always, or under a condition that the row names and that the agent can evaluate at start, such
  as values of other agent variables or whether a file is present at start. It says what an empty value does where the
  type admits one. An empty default is a default. The range of a number lies within the values that its destination type
  holds in its unit.
- **R7** (`startup`). The chart builds some agent variables from an input that the agent does not read, such as
  `AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL` from `IDENTITY_PROVIDER_URL`. Where such an agent variable stops the start
  because it is required and unset or empty (R2), the message also names that input, says that the chart builds the
  agent variable from it, and says that without the chart the operator sets the agent variable.

#### Names

- **R5** (`startup`). The agent takes the root level of the platform logger, and so the level of every line that its own
  code writes through the logger `authz-agent`, from `LOG_LEVEL` alone. A non-empty variable that the platform logger
  reads as `logging.level.root` or as the level of the logger `authz-agent`, such as `LOGGING_LEVEL_ROOT`,
  `logging_level_root`, or `LOGGING_LEVEL_AUTHZ-AGENT`, stops the start. A set variable other than `LOG_LEVEL` that the
  platform logger reads as `log.level`, such as `log_level`, stops the start whatever its value. So does a set variable
  whose name hides `LOG_LEVEL` from the platform logger, such as `LOG_LEVEL_X` or `LOG_LEVEL_PACKAGE_AUTHZ-AGENT`. Each
  message names the variable and `LOG_LEVEL`.
- **R6** (`startup`). A set environment variable whose name begins with `AUTHZ_`, in upper or lower case or a mix of
  both, and that is not an agent variable, a service variable, or a policy-admin variable stops the start, whatever its
  value, the empty string included, with a message that names the variable and not its value.
- **R8** (`chart`). A top-level key of the chart's values file that the chart passes to the agent as one agent variable
  has the name of that agent variable, and the chart passes it under that name. A key from which the chart builds an
  agent variable (R7), such as `IDENTITY_PROVIDER_URL`, is not such a key. Every top-level key whose name begins with
  `AUTHZ_` is a variable of a component that the chart deploys, and the settings table of that component has a row for
  it. For the agent, such a key is an agent variable, and the settings table has a row for it. A key that only the chart
  reads takes a name outside that prefix, such as `ephemeralStorage`.
- **R9** (`chart`). The values schema of the chart refuses a top-level key whose name begins with `AUTHZ_` and that is
  not a variable of a component that the chart deploys, such as the old name of a key that R8 takes out of the prefix,
  `AUTHZ_AGENT_EPHEMERAL_STORAGE_REQUEST` among them, or a misspelled name.

### Implementation notes

Adds no requirement. A test can compare the names that `config.go` reads, and the keys of the values file in the prefix
`AUTHZ_` (R8), with the rows of the settings table, which keeps R4 and R6 in step: a name that the code reads and the
table lacks breaks R4, and a row that no code reads documents a name that R6 refuses. Under R6 a variable in the prefix
`AUTHZ_` that the chart renders and the agent no longer reads stops the start under the chart, where the end-to-end
suite on kind fails, and in `test/svt/common/compose/docker-compose.yml`, which only a manual run of the load test
starts. The chart renders `LOG_LEVEL` as `LOGGING_LEVEL_ROOT` today, so the check of R5 and the rename of that variable
in the chart land in one change, or every installation with the chart stops the start.

### Justification

The agent runs with the chart and without it, and an operator who moves an installation from one to the other keeps the
same values. At 5a351ef5 the agent relied on the values schema: without the chart, a value such as `5s` for a number of
seconds, which the schema refuses, got the default of the agent. So the agent relies on no check, default, or
normalization of the chart (R1). The puller appends `/access/v3/config/policySets` to the base URL in
`AUTHZ_PAP_CLIENT_SOURCE_URL`, and both the chart and the agent remove a trailing slash from it, so
`https://pap.example.com/` gives the same requests with and without the chart. R1 keeps it so for each check or
normalization the chart gains later. A default address of the chart, such as `http://tenant-manager:8080`, names a
service of a cluster, so the agent keeps an empty one (R3). Every other default of the chart holds without the chart as
well, so the agent has the same one, and an agent variable left unset gives the same agent with the chart and without it
(R1).

A mistyped value of any agent variable stops the start, so an operator learns of it at once rather than running with a
default they did not choose (R2). A required variable has no default to fall back on while it is required, so a missing
value is one more value that its row does not accept (R2). A variable that a condition requires is marked in its row
with that condition (R4). The condition can rest on a file as well as on values: ADR-0096 R20 makes
`AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL` required under conditions that include whether the agent's token file is present at
the start. So R2 and R4 speak of a condition that the row names. R2 reads every enumerated value without regard to case,
so that no setting accepts a spelling another one refuses. The settings table keeps the list in one file, so a new
variable joins it in the change that adds it (R4). A variable can be optional and still have no default, so a row gives
the default and whether the variable is required separately (R4). A number that its destination type cannot hold would
overflow instead of being refused, so its range ends within that type, and the row gives the bound (R4).

A default address such as `http://tenant-manager:8080` names a service that only some networks have, whether the name
belongs to a Kubernetes Service or to a Compose service. With an address of tenant-manager the agent stays not ready
until the translation through tenant-manager succeeds (ADR-0093 R11), and with an empty one it uses the default tenant
as given (ADR-0093 R14). An empty default lets an agent without tenant-manager start, and an operator who has one names
it (R3).

The chart builds `AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL` from `IDENTITY_PROVIDER_URL`, which describes how the platform
lays out its Keycloak, and the agent does not read that value (ADR-0091 R78). An operator who moves the values of an
installation off the chart can set `IDENTITY_PROVIDER_URL` and expect the token endpoint to follow. So the message that
names the missing agent variable also names the value behind it under the chart and says what to set instead (R7). The
message adds to a refusal that R2 makes anyway, so an installation that passes `IDENTITY_PROVIDER_URL` to every service
and does not need the token endpoint still starts (R7). The chart also builds the provider `identity-provider` of the
provider files from `IDENTITY_PROVIDER_URL` (ADR-0105 R3), but the agent cannot tell how a provider file was written, so
R7 covers agent variables alone.

The platform logger takes its root level from more than one name, and from `log.level` where the root level is empty,
and a value it cannot parse costs only a warning (Context). So the log level of the agent has one name, `LOG_LEVEL`, in
the values file of the chart and in the environment alike (R8). Every other name that sets the log level stops the
start, and so does a name that sets the level of the logger `authz-agent` ahead of `LOG_LEVEL` or hides `LOG_LEVEL` from
the logger (R5). The level of a library's logger stays settable through `LOGGING_LEVEL_<name>`, such as
`LOGGING_LEVEL_FIBERSERVER`, since it changes no line that the code of the agent writes, while
`LOG_LEVEL_PACKAGE_<name>` hides `LOG_LEVEL` and stops the start (R5). An operator who copies the values key into the
environment then gets the same level, and the entrypoint of the base image reads the same name where `IMAGE_LOG_LEVEL`
is unset (Context).

A misspelled name, such as `AUTHZ_PAP_CLIENT_PULL_INTERVALS`, would leave its variable at the default with no message,
the outcome that R2 refuses for a value. So a name in the prefix `AUTHZ_` that is not an agent variable stops the start,
and a variable that the agent no longer reads, such as `AUTHZ_JWKS_BOOTSTRAP_REQUIRED` after ADR-0091 R64, falls under
the same rule (R6). Names outside the prefix belong to the runtime and to other programs, such as `PATH` and `HOSTNAME`,
and a misspelling there cannot be told from a variable meant for another program. So R6 refuses no name outside the
prefix. Outside the prefix, R5 alone refuses names that are not agent variables: those that the platform logger reads as
its root level or as the level of the logger `authz-agent`, and those that hide `LOG_LEVEL` from the platform logger.
`M2M_AUTH_MODE`, which the platform's deployer passes to every service, chooses the token the agent sends (ADR-0096 R2,
ADR-0092 R15), so it is an agent variable, and R2 checks its value. Inside the prefix, Kubernetes gives the container of
the agent a service variable for each Service of its namespace, `AUTHZ_AGENT_SERVICE_HOST` for the Service `authz-agent`
among them, and an environment file shared with authz-policy-admin holds its policy-admin variables, so R6 accepts both.
A misplaced secret lands in an unknown name as easily as in a known one, so the message leaves the value out (R6).
Releases up to v0.1.0 matched a name without regard to case, and the agent now reads it as written, so R6 compares the
prefix without regard to case, and `authz_pap_client_pull_interval` stops the start rather than leaving the interval at
its default.

An operator who moves an installation off the chart copies into the environment the keys of its values file that the
agent reads. A key in the prefix `AUTHZ_` that only the chart reads, such as `AUTHZ_AGENT_EPHEMERAL_STORAGE_REQUEST`,
would stop the start once copied (R6), and nothing in its name tells it from an agent variable. So a values key that
reaches the agent has the name of its environment variable, and the prefix `AUTHZ_` names the variables of the
components that the chart deploys (R8). A key in that prefix that the values schema let through, an old name or a
misspelling, would leave its setting at the default with no message, the outcome that R6 refuses in the environment, so
the schema refuses it (R9). A key that another chart reads, such as one of authz-policy-admin, is then refused like a
misspelling, If the chart deploys another component, a key in the prefix `AUTHZ_` is a variable of one of its components
under the same rules, with no exception per component (R8, R9).

### Alternatives considered

- **A1. Log a warning and keep the default for an invalid value.** Rejected by R2: the warning is easy to miss, and the
  agent would run, for example, with a pull interval the operator did not choose.
- **A2. Accept `1`, `yes`, `on`, `0`, `no`, and `off` for every boolean.** Rejected by R2: ADR-0091 R64 removes
  `AUTHZ_JWKS_BOOTSTRAP_REQUIRED`, the one setting that accepted them at 5a351ef5, so no setting needs them.
- **A3. Accept `LOGGING_LEVEL_ROOT` as a second name of the log level and check both.** Rejected by R5: with two names
  for one setting, an operator has to know which one the agent reads when both are set.
- **A4. Leave the checks to the values schema of the chart.** Rejected by R1 and R2: an installation without the chart
  would get none of them.
- **A5. Refuse every set variable that is not an agent variable.** Rejected by R6: the environment of a container holds
  variables of the runtime and of other programs, such as `PATH` and `HOSTNAME`, and the agent would stop in every
  installation.
- **A6. Turn the service variables off in the chart with `enableServiceLinks: false`, and refuse them too.** Rejected by
  R6: a Pod from manifests other than the chart would still get the service variables of `authz-agent`, and the agent
  would stop there.
- **A7. Refuse only the names on a list of retired variables.** Rejected by R6: a misspelled name would still start the
  agent on its default with no message.
- **A8. Keep `LOGGING_LEVEL_ROOT` as the one name, and have the chart render the values key `LOG_LEVEL` as it.**
  Rejected by R5 and R8: a value copied from the values file into the environment would stop the start. This reverses
  the choice that ADR-0101 R30 made while ADR-0101 was proposed (Context).

## Consequences

Negative:

- A value that the agent at 5a351ef5 read or replaced with its default and that its row does not accept, such as `5s`
  for a number of seconds, a number with a space around it, or `yes` for a boolean, now stops the start (R2).
- An installation without the chart now stops the start when its environment sets any of these: a non-empty
  `LOGGING_LEVEL_ROOT`, which an environment file shared with authz-policy-admin can hold; a non-empty
  `LOGGING_LEVEL_AUTHZ-AGENT`; `log_level`; or a name such as `LOG_LEVEL_X`. The operator moves the value to
  `LOG_LEVEL`, which the platform logger of authz-policy-admin reads as well. A level moved from
  `LOGGING_LEVEL_AUTHZ-AGENT` to `LOG_LEVEL` also applies to every logger of a library that no variable of its own sets
  (R5).
- A values file of an earlier installation that sets a key in the prefix `AUTHZ_` that only the chart reads, such as
  `AUTHZ_AGENT_EPHEMERAL_STORAGE_REQUEST`, fails to render until it uses the new name (R8, R9).
- A values file that the charts of the agent and of authz-policy-admin share, and that holds a key in the prefix
  `AUTHZ_POLICY_ADMIN_`, no longer renders the chart of the agent; each chart takes a values file of its own (R9).
- An installation without the chart that sets `IDENTITY_PROVIDER_URL` and writes no provider `identity-provider` into
  its provider files gets no message that names `IDENTITY_PROVIDER_URL`: the agent refuses the tokens of its Keycloak
  with `TOKEN_ISSUER_UNKNOWN` (R7, ADR-0104 R21).
- An installation that ran v0.1.0 without the chart and uses tenant-manager sets `AUTHZ_TENANT_MANAGER_URL` before it
  upgrades. Without it the agent sends no request to tenant-manager: it uses the default tenant as given (R3,
  ADR-0093 R14).
- An installation without the chart whose environment still sets a variable that the agent no longer reads, such as
  `AUTHZ_JWKS_BOOTSTRAP_REQUIRED`, now stops the start, and removes the variable before it upgrades (R6).
- A misspelled name in the prefix `AUTHZ_` that has the form of a service variable, such as `AUTHZ_PUBLIC_PORT`, or that
  begins with `AUTHZ_POLICY_ADMIN_`, still starts the agent with no message (R6).
- Releases before 1.0, v0.1.0 included, carry no stable configuration commitment. An installation without the chart can
  meet the changes that R2, R3, R5, and R6 bring when it upgrades, and an installation with the chart can meet the
  renames of R8 and the refusals of R9. O1 asks whether the platform agrees.

## Open points

- **O1.** Does the support window of the Netcracker platform cover v0.1.0? The top-level `README.md` waives a
  configuration commitment for releases before 1.0, but the platform applies the window of a repository only where it is
  longer than its own. The architect (`mr-joom`) decides. If the platform window does not cover releases before 1.0, R2,
  R3, R5, R6, R8, and R9 stand as written. If it covers v0.1.0, three things hold for the deprecation period that the
  platform requires. A value or a name that R2, R5, or R6 refuses and that v0.1.0 accepted gets a warning that names it
  instead of stopping the start. The default that R3 changes stays. The chart also reads the old name of each values key
  that R8 renames, and accepts a key whose name begins with `AUTHZ_POLICY_ADMIN_`, instead of refusing them (R9). O1
  affects R2, R3, R5, R6, R8, and R9.
