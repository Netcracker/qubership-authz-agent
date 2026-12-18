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
  the agent's token, the agent's client credentials token, and the agent's token file, as ADR-0096 defines them;
  ADR-0096 R2, the token that each value of `M2M_AUTH_MODE` has the agent send; ADR-0096 R20, the inputs that stop the
  start in each mode; and ADR-0096 R24, how whoever writes the agent's token file replaces and renews it.
- [authz-agent-ADR-0104: Describe the two trusted providers in a fixed directory of provider files](20261123-authz-agent-adr-0104-trusted-provider-files.md):
  the provider directory and the provider files (ADR-0104 R1, R2), the reading of the provider files
  at start alone (ADR-0104 R5), the two providers and their types (ADR-0104 R6), `readinessRealms`, to which the agent
  adds no realm of its own (ADR-0104 R13), the required sources (ADR-0104 R25), the Kubernetes token (ADR-0104 R22), and
  the refusal of a token whose `iss` matches no provider (ADR-0104 R21).
- [authz-agent-ADR-0105: Let an operator override parts of the trusted providers through the Helm chart values](20261123-authz-agent-adr-0105-providers-through-chart-values.md):
  ADR-0105 R16, the realm that the chart lists in `readinessRealms` by default.
- [authz-agent-ADR-0106: Trust a private CA only through the system roots of the agent's image](20261123-authz-agent-adr-0106-trust-a-private-ca-through-the-system-roots.md):
  the system roots and the cluster CA, and ADR-0106 R1, which has every HTTPS request of the agent verify against
  them.
- [authz-agent-ADR-0107: Have the agent check its own settings, whether or not the chart renders them](20261125-authz-agent-adr-0107-agent-checks-its-own-settings.md):
  the checks of the agent's settings, which hold on this target as on any other, and ADR-0107 R3, the empty default of
  the address of a service.

## Context

The agent is documented to run only in Kubernetes. Some installations have no Kubernetes and run containers with Docker
or another OCI container runtime. In Kubernetes the cluster and the chart provide facilities that the agent relies on,
from the restart of a container that hangs to a rolling update.

The image of the agent is built on the platform's base image `qubership-core-base`, whose entrypoint runs the service.
On `SIGTERM` that entrypoint waits `SIGTERM_EXIT_DELAY` seconds, 10 by default, before it forwards the signal, to avoid
502 and 503 errors during a rollout ([the guide of the base
image](https://github.com/Netcracker/qubership-core-base-images/blob/ba89b2d078bc9ba12b2953a9d7bd14aaa997ecad/agent-packages/qubership-dockerfile-usage/.apm/skills/qubership-dockerfile-usage/SKILL.md)).
At each start of the container, it adds the CA certificates under `/tmp/cert` to the trust store of the container
([its README](https://github.com/Netcracker/qubership-core-base-images/blob/ba89b2d078bc9ba12b2953a9d7bd14aaa997ecad/README.md#adding-custom-certificates)).
Under a read-only root file system the base image needs the deployment to mount the paths its entrypoint writes
([the guide](https://github.com/Netcracker/qubership-core-base-images/blob/ba89b2d078bc9ba12b2953a9d7bd14aaa997ecad/agent-packages/qubership-dockerfile-usage/.apm/skills/qubership-dockerfile-usage/SKILL.md)),
and the image declares volumes for the directories of that trust store
([`Dockerfile`](https://github.com/Netcracker/qubership-core-base-images/blob/ba89b2d078bc9ba12b2953a9d7bd14aaa997ecad/images/core-alpine/Dockerfile#L33-L38)),
which a runtime such as Docker creates. The entrypoint never deletes a certificate it added, so on such a runtime a
certificate removed from `/tmp/cert` stays trusted across a restart of the container and across a re-creation that keeps
the volumes of the earlier container
([qubership-core-base-images#388](https://github.com/Netcracker/qubership-core-base-images/issues/388)).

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

#### The duties without Kubernetes

- **R33** (`container`). The container page states the duty of each row of this table whose owners include the runtime
  or the operator, and the loss of each row whose owner is none:

  | What Kubernetes, the chart, or the image provides | Owner on the container target | Duty |
  | --- | --- | --- |
  | Container hardening | Operator | Runs the container as the user of the image or as any uid in group 0 other than 0, with no new privileges, a read-only root file system, the default seccomp profile, and all capabilities dropped (R4). |
  | Restart after the process exits | Runtime | Restarts the container when the agent exits (R32). |
  | Restart of an agent that hangs | Operator | Restarts the container after consecutive failed checks of `/health` on the internal surface (ADR-0091 R18). Counts failures only after a finite startup grace period. |
  | Readiness | Runtime and operator | The runtime checks `/ready` on the internal surface (ADR-0091 R14), and the operator starts no dependent container and sends no client to the agent before it passes. |
  | Metrics | Operator | Scrapes `/prometheus` on the internal surface. |
  | Secrets | Operator | Lets no user of the host other than the uid the agent runs as read the client credentials, the agent's token file, or a file that replaces the agent's token file. |
  | The token for `netcracker` | Operator | Has the agent send its client credentials token (ADR-0096 R2) where the recipients accept it. Where the recipients accept only Kubernetes tokens, sets `M2M_AUTH_MODE` to `k8s` or `hybrid`, writes a token that the recipients accept at the agent's token file before the start, and replaces and renews it as ADR-0096 R24 requires, in a way that makes each completed replacement visible at the agent's token file inside the container. The page names one such way of renewing the token. It also names the values of `M2M_AUTH_MODE` and, for each, the inputs without which the agent stops the start on this target (ADR-0096 R20). |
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
  | A pause before the stop | Operator | Sets `SIGTERM_EXIT_DELAY` to `0`, so that nothing delays `SIGTERM` to the agent. |
  | Trust in a private CA | Operator | Puts the CA certificates into `/tmp/cert` as the base image `qubership-core-base` documents, and after it changes them re-creates the container without the volumes of the earlier container. |
  | Replicas, their spread over nodes, autoscaling, and a rolling update | None | Nothing keeps a second agent serving while the agent is replaced or while its host is down, so an upgrade or a failure of the host stops the authorization checks for its duration, and nothing adds an agent under load. |
  | The token for the API server, the cluster CA, and the topology file | None | Nothing gives the agent a token for the API server, the cluster CA, or a topology file. With provider files that hold no provider `kubernetes`, the agent needs none of them (R5). |

- **R34** (`container`). The Compose example, with its placeholders replaced by the addresses and the credentials of an
  installation, brings the agent to ready on the container target. It meets the duties of R33 for container hardening,
  the restart after the process exits, readiness, network isolation, the pause before the stop, and graceful
  termination, and it uses `https` in every URL it gives the agent.

#### The README files

- **R28** (`container`). The top-level `README.md` and `components/authz-agent/README.md` link the container page as a
  supported way to run the agent, and neither states that the agent runs only in Kubernetes.

### Justification

No rule depends on Docker: the container target is defined by what an OCI container runtime can do, and Docker Compose
appears only in the example (R34). An installation on this target may have no API server, and a provider `kubernetes`
would keep the agent waiting for keys that it cannot get (ADR-0104 R25, ADR-0091 R14), so the agent runs without one
(R5). The agent needs neither root nor a writable root file system, and R4 keeps it so.

A runtime restarts a container only when its process exits, and kills one that outlives its stop timeout. So the agent
exits on a failure it does not recover from (R32), and stops within 10 seconds of `SIGTERM` or Ctrl-C, a bound that the
runtime waits out (R31, R33). The pause of the entrypoint gives a rollout in Kubernetes the time to take the Pod out of
its Services. This target has no Services to update, so the pause would only lengthen each stop, and the stop timeout of
every runtime would have to cover the pause as well as the bound of R31; so the operator turns the pause off (R33).

R33 lists what Kubernetes, the chart, and the image provide, so that nothing the agent relies on goes without an owner
or a record of its loss. Most rows follow from one change: what the cluster held, the operator holds. The configuration
becomes files of the host instead of ConfigMaps and Secrets behind the access control of the API server, and whoever can
write a provider file, a CA, the environment, or the agent's token file, or controls the runtime, can make the agent
trust keys or servers of their own; so only the operator may. Two duties have reasons a reader would not guess. A
liveness check that counts failures from the start of the container restarts an agent that is only starting, again and
again. A check that waits for the surfaces to open never restarts an agent that hangs before it opens them. So failures
count only after a finite grace period. A bind mount of a single file keeps showing the file that a rename on the host
replaced, so the token file is renewed in a way that reaches the container.

The public surface takes bearer tokens over plain HTTP, and TLS stays outside the agent, as the architect decided. On a
network that another container or host can read, those tokens and the agent's own calls are exposed: with the `NET_RAW`
that Docker grants by default, a container on a shared network can capture or spoof traffic, and an `http` key URL lets
anyone on the path sign tokens that the agent accepts. Which networks a path crosses depends on how the runtime connects
its ends, so the record states the property, a private path, and the container page names setups that have it (R33). The
TLS proxy keeps the limits of the gateways of the chart, which publish `check/filter` on the internal gateway alone
(R33).

A private CA reaches the agent only through the system roots (ADR-0106 R1), and the entrypoint of the image adds the
certificates under `/tmp/cert` to them. A removed certificate stays trusted until the container is re-created without
its volumes (Context), so the operator re-creates it that way after each change (R33).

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
- **A13. Keep the pause of the entrypoint and have the runtime wait it out.** Rejected by R33 and R34: the pause takes
  no client off the agent on this target, each stop would take `SIGTERM_EXIT_DELAY` seconds longer, and every runtime
  would need a stop timeout above the pause and the bound of R31 together, where `docker stop` waits 10 seconds by
  default.

## Consequences

Negative:

- The container target does not restart a container that hangs without exiting, so the monitoring of the installation
  has to (R33).
- Nothing takes an agent that stops being ready after its start out of service, so requests keep reaching it (R33).
- Under a runtime that restarts the container on exit, a configuration that stops the start makes the runtime start the
  agent again and again, each start ending with the same message in the logs of the container (R32, R33).
- A change to an environment variable of the container has no effect until the operator re-creates the container, and a
  change to a provider file or a CA has none until the container starts again. A certificate removed from `/tmp/cert`
  stays trusted until the operator re-creates the container without the volumes of the earlier container (R33).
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
