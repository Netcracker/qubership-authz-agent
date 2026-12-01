# Run the agent from its image in a container runtime without Kubernetes

## Status

Proposed

<!-- markdownlint-disable-next-line MD001 -->
#### Owner

kichasov

#### Participants and approvers

- The project architect (`mr-joom`) approves this record. On 2026-11-23 the architect and the owner of the policy
  decision code agreed that `M2M_AUTH_MODE` no longer decides which tokens the agent accepts, so the container target
  can run without the provider `kubernetes` (R5).
- The Netcracker/qubership-authz-agent maintainers (kichasov).

#### Related ADRs

- [authz-agent-ADR-0080: Replace Envoy, the Lua filters, and the OPA container with one Go service that embeds OPA](20260907-authz-agent-adr-0080-single-go-service-with-embedded-opa.md):
  the one image of the agent that this record runs outside Kubernetes.
- [authz-agent-ADR-0091: Verify tokens before policy evaluation against the keys of trusted issuers](20261029-authz-agent-adr-0091-verify-tokens-before-policy-evaluation.md):
  the term stops the start; ADR-0091 R14, readiness; ADR-0091 R18, liveness; ADR-0091 R44, the leeway against the clock;
  and ADR-0091 R78, `IDENTITY_PROVIDER_URL`, which the agent does not read.
- [authz-agent-ADR-0092: Accept any verified token in Authorization and limit a caller that is not M2M to its tenant](20261029-authz-agent-adr-0092-tokens-in-authorization.md):
  the check routes.
- [authz-agent-ADR-0093: Take the tenant of a decision from the verified user token, then from the request](20261029-authz-agent-adr-0093-tenant-of-a-decision.md):
  ADR-0093 R11 and R13, the translation of the default tenant through tenant-manager with the agent's token.
- [authz-agent-ADR-0094: Accept Kubernetes service account tokens from the namespaces of the installation](20261029-authz-agent-adr-0094-kubernetes-service-account-tokens.md):
  the topology file, the token for the API server, and the token for `netcracker`, which exist only in a cluster.
- [authz-agent-ADR-0096: Choose the token the agent sends by `M2M_AUTH_MODE`](20261105-authz-agent-adr-0096-token-the-agent-sends.md):
  the agent's token, the agent's client credentials token, and the agent's token file, as
  [#338](https://github.com/Netcracker/qubership-authz-agent/pull/338) defines them; ADR-0096 R2, the token that each
  value of `M2M_AUTH_MODE` has the agent send; ADR-0096 R20, the inputs that stop the start in each mode; and
  ADR-0096 R24, how whoever writes the agent's token file replaces and renews it.
- [authz-agent-ADR-0104: Describe the two trusted providers in a fixed directory of provider files](https://github.com/Netcracker/qubership-authz-agent/pull/329),
  proposed in #329: the provider directory and the provider files (ADR-0104 R1, R2), the reading of the provider files
  at start alone (ADR-0104 R5), the two providers and their types (ADR-0104 R6), `readinessRealms`, to which the agent
  adds no realm of its own (ADR-0104 R13), the required sources (ADR-0104 R25), the Kubernetes token (ADR-0104 R22), and
  the refusal of a token whose `iss` matches no provider (ADR-0104 R21).
- [authz-agent-ADR-0105: Let an operator override parts of the trusted providers through the Helm chart values](https://github.com/Netcracker/qubership-authz-agent/pull/332),
  proposed in #332: ADR-0105 R16, the realm that the chart lists in `readinessRealms` by default.
- [authz-agent-ADR-0106: Trust a private CA only through the system roots of the base image](https://github.com/Netcracker/qubership-authz-agent/pull/330),
  proposed in #330: the system roots and the cluster CA; ADR-0106 R1, which has every HTTPS request of the agent verify
  against them; and ADR-0106 R6, what the system roots hold.
- [authz-agent-ADR-0107: Have the agent check its own settings, whether or not the chart renders them](https://github.com/Netcracker/qubership-authz-agent/pull/359),
  proposed in #359: the checks of the agent's settings, which hold on this target as on any other, and ADR-0107 R3, the
  empty default of the address of a service.

## Context

The agent is documented to run only in Kubernetes. Some installations have no Kubernetes and run containers with Docker
or another OCI container runtime. In Kubernetes the cluster and the chart provide facilities that the agent relies on,
from the restart of a container that hangs to a rolling update. The image of the agent runs the agent binary as its
entrypoint ([`Dockerfile`](../../build/authz-agent/Dockerfile)), so the agent receives `SIGTERM` from the runtime at
once.

## Decision

We will support running the agent from its release image in an OCI container runtime without Kubernetes, configured by
environment variables and mounted files alone, and give each duty that Kubernetes and the chart carry to the agent, the
runtime, or the operator, or record it as lost. The repository ships an example for Docker Compose.

### Terms

- **Container target**: the agent run from its release image, on `linux/amd64` or `linux/arm64`, by an OCI container
  runtime, with no Kubernetes component, that can do each of these: run the container as a uid other than 0, with a
  read-only root file system, no new privileges, its default seccomp profile, and all Linux capabilities dropped; limit
  its memory and its CPU; pass environment variables to it; mount files and directories of the host into it; send
  `SIGTERM` to it and wait a set time before it kills it; restart it when its process exits; and check an HTTP endpoint
  of it on a schedule.
- **Compose example**: `deploy/docker/compose.yaml` and the files beside it in `deploy/docker`, run by Docker Compose v2
  on Docker Engine.
- **Container page**: `deploy/docker/README.md`.
- **Public surface**: the listener whose address `AUTHZ_PUBLIC_ADDR` sets.
- **Internal surface**: the listener whose address `AUTHZ_HTTP_ADDR` sets.
- **Private path**: a network path between the agent and one peer on the same host that no container other than the two,
  no process of another user of the host, and no other host can read or inject packets into.
- **Check route**: as ADR-0092 defines it.
- **Stops the start**: as ADR-0091 defines it.
- **Agent variable**: as ADR-0107 defines it.
- **The agent's token**, **the agent's client credentials token**, **the agent's token file**: as ADR-0096 defines
  them.
- **Provider directory**, **provider file**, **provider `identity-provider`**, **provider `kubernetes`**, **`realms`
  provider**, **`single` provider**, **required source**, **Kubernetes token**: as ADR-0104 defines them.
- **Token for the API server**, **token for `netcracker`**, **topology file**: as ADR-0094 defines them.
- **System roots**, **cluster CA**: as ADR-0106 defines them.

### Rules

#### The image and the agent

- **R4** (`image`, `startup`). On the container target, running as the user of the image or as any uid in group 0, with
  no new privileges, the default seccomp profile, a read-only root file system, and all Linux capabilities dropped,
  changes neither whether the agent starts nor whether it becomes ready.
- **R5** (`startup`). With provider files that hold the provider `identity-provider`, as a `realms` or a `single`
  provider, and no provider `kubernetes`, the agent starts, becomes ready, and serves on the container target with
  environment variables and mounted files alone: no Kubernetes API server, no service account token, and no topology
  file.
- **R31** (`startup`). Once the agent process receives `SIGTERM` or `SIGINT`, the agent accepts no new connection on
  either surface, finishes each request in flight that ends within 10 seconds, and exits within 10 seconds.
- **R32** (`startup`). The agent exits with a non-zero status when it stops the start, and when either surface stops
  serving for a reason other than `SIGTERM` or `SIGINT`.
- **R36** (`image`). The image holds `curl` on its `PATH`, and the user of the image and any uid in group 0 can run it.

#### The duties without Kubernetes

- **R33** (`container`). The container page states the duty of each row of this table whose owners include the runtime
  or the operator, and the loss of each row whose owner is none:

  | What Kubernetes or the chart provides | Owner on the container target | Duty |
  | --- | --- | --- |
  | Container hardening | Operator | Runs the container as the user of the image or as any uid in group 0 other than 0, with no new privileges, a read-only root file system, the default seccomp profile, and all capabilities dropped (R4). |
  | Restart after the process exits | Runtime | Restarts the container when the agent exits (R32). |
  | Restart of an agent that hangs | Operator | Checks the liveness of the agent (ADR-0091 R18) on `/health` of the internal surface once the agent has opened its surfaces, or after a start period no shorter than the time the agent takes to open them, and restarts the container after consecutive failed checks. |
  | Readiness | Runtime and operator | The runtime checks `/ready` on the internal surface (ADR-0091 R14), and the operator starts no dependent container and sends no client to the agent before it passes. |
  | Metrics | Operator | Scrapes `/prometheus` on the internal surface. |
  | Secrets | Operator | Lets no user of the host other than the uid the agent runs as read the client credentials, the agent's token file, or a file that replaces the agent's token file. |
  | The token for `netcracker` | Operator | Has the agent send its client credentials token (ADR-0096 R2) where the recipients accept it. Where the recipients accept only Kubernetes tokens, sets `M2M_AUTH_MODE` to `k8s` or `hybrid`, writes a token that the recipients accept at the agent's token file before the start, and replaces and renews it as ADR-0096 R24 requires, so that each read of the agent's token file inside the container finds the latest token whole. The page names one such way of renewing the token. It also names the values of `M2M_AUTH_MODE` and, for each, the inputs without which the agent stops the start on this target (ADR-0096 R20). |
  | Provider files | Operator | Mounts the provider files in the provider directory (ADR-0104 R1). Lists in the `readinessRealms` of a `realms` provider `identity-provider` the realms whose keys the agent waits for before it becomes ready: by default the realm that the M2M clients of the installation use, as the chart by default lists `cloud-common`, the platform's realm for them (ADR-0105 R16). |
  | Restart after the configuration changes | Operator | Re-creates the container after it changes an environment variable of the container, since the runtime keeps the environment that the container was created with, and restarts the container after it changes a provider file, which the agent reads only at start (ADR-0104 R5). |
  | Who may change the configuration | Operator | Lets no user other than the operator change, replace, or redirect a file that decides what the container runs with, such as a provider file, a CA certificate under `/tmp/cert`, the client credentials, the agent's token file, or a file that defines the container and its environment, and lets no other user control the container through the runtime. Gives the agent no write access to any such file of the host. |
  | Service names | Agent and operator | ADR-0107 R3 gives the default of each agent variable that holds the address of a service, and the operator sets the address of each service that the installation uses. |
  | Network isolation | Operator | Lets a client reach the public surface only through the TLS proxy on the same host or over a private path of its own. Publishes the internal surface only on an interface that the monitoring reaches and that a firewall or a private network closes to every other host, and the page warns that the internal surface serves the metrics and the probes. |
  | TLS for clients | Operator | Runs a proxy that terminates TLS in front of the public surface on the same host, and has it reach the public surface over a private path. A load balancer on another host reaches the agent through that proxy over TLS. The page defines a private path and names setups that have one. |
  | Routes of the platform gateway | Operator | Sends the clients to the TLS proxy on the same host. Has the TLS proxy forward only the check routes (ADR-0092), and forward `check/filter` under `/access/v1` and `/access/v2` only on a listener that only the services of the installation reach, as the internal gateway of the platform does. |
  | A cluster network for the calls of the agent | Operator | Uses `https` for every service whose address a setting or a provider file gives the agent, tenant-manager included, unless the agent reaches that service over a private path. The page states what `http` lets anyone on the network path do: serve keys of their own and forge tokens that the agent accepts, read the client secret or the agent's token, or answer for tenant-manager and choose the policy data of the default tenant. |
  | Resource limits | Operator | Sets a memory limit and a CPU limit on the container. |
  | A limit on ephemeral storage | None | Nothing bounds what the container writes to its volumes on the host. |
  | Resource requests | None | Nothing reserves CPU, memory, or ephemeral storage for the agent on the host. |
  | Log collection and rotation | Operator | Collects the logs of the container and rotates them. |
  | Clock | Operator | Keeps a host clock that differs from the clocks of the token issuers by less than the leeway of ADR-0091 R44. |
  | Graceful termination | Agent and runtime | The agent stops within the time of R31, and the runtime waits for the container to exit, longer than 10 seconds after the agent receives `SIGTERM`, before it kills the container. |
  | A pause before the stop | None | Nothing delays `SIGTERM` to the agent. |
  | Trust in a private CA | Operator | Puts the CA certificates in PEM files directly under `/tmp/cert`, keeps `/tmp/cert` listable and those files readable to the agent's process, leaves `SSL_CERT_FILE` and `SSL_CERT_DIR` at the values of the image (ADR-0106 R6), and restarts the container after it changes the certificates. The page names a setup of the container under which the system roots hold what ADR-0106 R6 states. |
  | Replicas, their spread over nodes, autoscaling, and a rolling update | None | Nothing keeps a second agent serving while the agent is replaced or while its host is down, so an upgrade or a failure of the host stops the authorization checks for its duration, and nothing adds an agent under load. |
  | The token for the API server, the cluster CA, and the topology file | None | Nothing gives the agent a token for the API server, the cluster CA, or a topology file. With provider files that hold no provider `kubernetes`, the agent needs none of them (R5). |

- **R34** (`container`). The Compose example, with its placeholders replaced by the addresses and the credentials of an
  installation, brings the agent to ready on the container target. It meets the duties of R33 for container hardening,
  the restart after the process exits, readiness, network isolation, and graceful termination, and it uses `https` in
  every URL it gives the agent.

#### The README files

- **R28** (`container`). The top-level `README.md` and `components/authz-agent/README.md` link the container page as a
  supported way to run the agent, and neither states that the agent runs only in Kubernetes.

### Implementation notes

Adds no requirement. The base image ships `curl`, so the image meets R36 as long as its base image does.

### Justification

No rule on the agent, its image, or the duties of R33 depends on Docker. The agent and its image need only what an OCI
container runtime provides, so the container target is defined by those capabilities, and Docker Compose appears only in
the example (R34). The agent needs neither root nor a writable root file system, and R4 keeps it so.

The token for the API server and the topology file exist only in a cluster, and an installation on the container target
may have no API server at all. A provider `kubernetes` would still be a required source (ADR-0104 R6, R25), and the
agent would wait for the keys of an API server that such an installation does not have (ADR-0091 R14). So R5 requires
the agent to work without one, whichever type the provider `identity-provider` has.

Kubernetes restarts a container whose liveness probe fails, and waits for the grace period of the Pod after `SIGTERM`.
The container target guarantees a restart only when the process exits, and a kill when the container does not stop
within the wait of the runtime. So the agent exits on a failure it does not recover from (R32), and it stops within a
bound that the runtime waits out (R31, R33). `docker run` with a terminal passes Ctrl-C to the container as `SIGINT`, so
that stop has the same bound (R31). Docker waits 10 seconds by default from the moment it sends the signal to the
container, the same 10 seconds that R31 gives the agent, so the Compose example waits longer (R33, R34). A pause before
`SIGTERM` lets the endpoints of the Services of a Pod drop it before the agent stops accepting connections. The
container target has no such endpoints, and while the one agent is replaced the authorization checks stop anyway, so
nothing waits there (R33). Docker reports the health of a container only through a healthcheck, and a healthcheck that
passed while `/ready` reports the agent not ready would let `docker compose up --wait` go on with an agent that is not
ready (R33, R34). Docker and Podman run a healthcheck as a command inside the container, so the image keeps `curl` for
it, runnable under every uid that R4 allows (R36).

Every facility that Kubernetes and the chart provide falls to the agent, the runtime, or the operator, or is lost, and
the container page tells the operator which duties are theirs (R33). The chart runs the container hardened, and R4 lets
the operator do the same with the user of the image or a uid in group 0 (R33). The container target does not restart a
container that hangs without exiting, so the monitoring of the installation checks its liveness on `/health`, whose
answer keys and tenant-manager do not change (ADR-0091 R18), and restarts it, and the internal surface is reachable from
the monitoring and from no other host (R33). The agent fetches the keys of its providers before it opens either surface,
so `/health` refuses connections for the whole start, and where Keycloak is slow or unreachable, each request for keys
first waits out its timeout. A check from the moment the container starts would restart an agent that is only starting,
and the new container would start the same way, so the check waits for the start and restarts the container only after
consecutive failures (R33). The agent reads the provider files only at start (ADR-0104 R5), and nothing on the container
target restarts it when they change, so the operator does. The agent adds no realm to `readinessRealms` (ADR-0104 R13).
A provider file that leaves out the realm of the M2M clients lets the agent report ready before it holds a key of that
realm, and `docker compose up --wait` and the dependent containers then go on. The chart lists a realm by default for
this reason (ADR-0105 R16), and on the container target the operator does (R33). A runtime keeps the environment that a
container was created with, so a changed environment variable reaches the agent only in a new container (R33). The agent
sets its Go memory limit from the memory limit of its container, so without a limit on the container a large policy set
can grow until the OOM killer of the host picks a process (R33). Without a CPU limit the agent can take every CPU of the
host from the TLS proxy on the same host (R33). The limit on ephemeral storage of the chart bounds what a container
writes to its node; nothing on the container target bounds what a container writes to its volumes (R33). Nothing on the
container target reserves CPU, memory, or ephemeral storage for a container, as the requests of the chart do on a node,
so the other containers of the host can take them from the agent (R33). Token checks compare `exp` and `nbf` with the
host clock, with a leeway of 30 seconds (ADR-0091 R44), and a clock that is further off makes the agent refuse valid
tokens or accept expired ones; any way of keeping time meets the duty (R33). A bind mount keeps the owner and the mode
of each file of the host, so a credential that another user of the host can read stays readable to that user while the
agent uses it (R33). In a cluster the access control of the API server decides who may change the ConfigMaps and Secrets
that hold the configuration of the agent. On the container target that configuration is files of the host. A user who
can write a provider file can add an issuer with keys of their own and, after the next restart, sign tokens that the
agent accepts for any subject and tenant; one who can write the CAs can have the agent trust a server of their own in
place of Keycloak or the policy source, one who can write the environment of the container can point the agent at a
Keycloak or a policy source of their own, one who can write the agent's token file chooses the token that the agent
presents to its recipients, and one who can write the file that defines the container can mount provider files of their
own. A user who can write a directory on the path to such a file can replace it without writing the file itself, and a
user who controls the runtime, such as a member of the group `docker`, can re-create the container with mounts of their
own. So only the operator changes those files and controls the runtime (R33). On the container target nothing writes the
agent's token file, so an operator whose recipients accept the client credentials token has the agent send that, and one
whose recipients accept only Kubernetes tokens writes and renews the file as ADR-0096 R24 requires. A bind mount of the
file itself keeps showing the container the file that a rename on the host replaced, so the page names a way of renewing
that reaches the container (R33). An operator who copies the settings of a Kubernetes installation can carry
`M2M_AUTH_MODE` over without the inputs that the value needs, and the agent then stops the start, so the page names the
values and what each needs (R33).

The public surface takes bearer tokens over plain HTTP. A proxy on another host would send them over the host network in
clear text, and any host that reaches the published port could call the agent past the proxy, so the proxy runs on the
same host (R33). The chart publishes every check route on the internal gateway of the platform, and every check route
other than `check/filter` under `/access/v1` and `/access/v2` on its public and private gateways, so no gateway gives a
client outside the cluster the filter routes. It publishes no other path of the public surface on any gateway. A TLS
proxy that forwards every path would let any of its clients reach the filter routes and those other paths, so the
operator has the proxy keep the limits of the gateways on its listeners (R33). TLS stays outside the agent for its
clients, as the architect decided. Inside a cluster a call to `http://identity-provider:8080` stays in the cluster
network. On the container target Keycloak, tenant-manager, and the policy source often run on other hosts. An `http` key
URL there lets anyone on the path serve keys of their own and sign tokens that the agent accepts for any subject and
tenant. An `http` token endpoint sends the client secret in clear text, and the agent sends its own token to the policy
source and to tenant-manager, whose answer chooses the policy data of the default tenant (ADR-0093 R11, R13). On the
same host, another container can read the path between the agent and a peer wherever it shares a network that the path
crosses. Docker grants `NET_RAW` to a container by default. With it, a container on a container network that the path
crosses can spoof ARP replies or capture packets, and so can a container on the host network where the path crosses an
interface of the host. Either can then read the tokens between the proxy and the agent, or answer in place of a service
that the agent calls over `http`. Which networks a path crosses depends on how the runtime connects the two: a shared
network namespace, a container network, a port that it publishes, or the host network. So the record states the
property, a private path, and the container page names setups that have it (R33). A client container on the same host
that reaches the public surface over a network that other containers share sends its bearer token where they can read
it, as the proxy would over such a network, so a client reaches the public surface only through the proxy or over a
private path of its own (R33). Plain HTTP runs only over a private path: between the agent and the TLS proxy, and
between the agent and a service that it calls. The operator uses `https` for every other service (R33).

Every HTTPS request of the agent verifies the certificate against the system roots alone (ADR-0106 R1), and the system
roots hold the CAs directly under `/tmp/cert` as they are when the container starts (ADR-0106 R6). So the operator puts
a private CA there and restarts the container after a change. `SSL_CERT_FILE` and `SSL_CERT_DIR` tell Go where to read
the system roots, and ADR-0106 R6 holds while they keep the values of the image, so the operator leaves them at those
values. A CA file that the agent's process cannot list or read is left out of the system roots with no error, so the
operator keeps them readable. A mount or a volume over a directory of the system roots can hide the CAs of the image, or
keep the CA bundle of an earlier image or a CA that the operator removed, so the page names a setup that keeps the
system roots as ADR-0106 R6 states (R33).

A reader looks in the README files for how to run the agent, so both link the container page, and a sentence that ties
the agent to Kubernetes would send that reader away (R28).

### Alternatives considered

- **A7. Leave both surfaces reachable from every host on the network.** Rejected by R33: anyone on the network could
  read the metrics, and a client that reached the public surface directly would send its bearer token in clear text,
  where anyone on the network path can read and reuse it.
- **A10. Ship the example as a `docker run` command line.** Rejected by R34: the stop timeout, the healthcheck, the
  restart policy, and the port bindings would each become a flag that every operator has to repeat.
- **A12. Let a proxy on another host reach the public surface over the host network.** Rejected by R33: bearer tokens
  would cross the host network in clear text, and every host that reaches the published port could call the agent past
  the proxy.

## Consequences

Negative:

- The container target does not restart a container that hangs without exiting, so the monitoring of the installation
  has to (R33).
- Nothing takes an agent that stops being ready after its start out of service, so requests keep reaching it (R33).
- Under a runtime that restarts the container on exit, a configuration that stops the start makes the runtime start the
  agent again and again, each start ending with the same message in the logs of the container (R32, R33).
- A change to an environment variable of the container has no effect until the operator re-creates the container, and a
  change to a provider file or a CA has none until the operator restarts it (R33).
- Nothing keeps a second agent serving while the agent is replaced or while its host is down, so an upgrade or a failure
  of the host stops the authorization checks of the installation for its duration (R33).
- Nothing reserves CPU or memory for the agent on the host, so the other containers of the host can slow it down (R33).
- A PIP that a policy declares by the name of a Kubernetes Service is reached only where the operator gives that name
  to a container or a host, and one that a policy declares with an `http` URL receives the agent's token in clear text
  on the network path to it: the duties of R33 cover the addresses that the operator sets, and not the declarations in
  the policies.
- On the container target the operator writes the address of Keycloak in the provider file, once for the issuers and
  once for the keys, and again as the token endpoint of the agent's client credentials token (ADR-0091 R78).
- Where the provider files on the container target hold no provider `kubernetes`, as R5 allows, no token is a Kubernetes
  token, and a token that an API server signs is refused unless a provider `identity-provider` names its issuer, and
  then it gets none of the checks of a Kubernetes token (ADR-0104 R21, R22).
