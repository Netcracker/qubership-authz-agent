# Run authz-agent under Docker

`compose.yaml` runs the agent from its image with Docker Compose, without Kubernetes, on `linux/amd64` or `linux/arm64`.
The agent accepts the tokens of the realms that `authz/providers/identity-provider.json` describes. No file there
describes a Kubernetes API server, so the agent refuses a Kubernetes service account token. By default
(`M2M_AUTH_MODE=legacy`), it gets its own token from the identity provider with client credentials; `agent.env` also
lists what `hybrid` and `k8s` need on this target
([ADR-0096](../../docs/decisions/20261105-authz-agent-adr-0096-token-the-agent-sends.md) R2, R20).

| File | What it holds |
| --- | --- |
| `compose.yaml` | The service: image, ports, mounts, stop grace period, healthcheck, restart policy |
| `agent.env` | The settings of the agent and of the entrypoint of its image, each with its default and what it does |
| `authz/providers/identity-provider.json` | The identity provider whose tokens the agent accepts |
| `secret/username`, `secret/password` | The client id and secret of the agent; you create them, git ignores them |

## Before you start

- Docker Engine 28.3.3 or later with the Docker Compose plugin, whose `up` command takes `--wait`. An earlier Engine can
  let another host on the network reach a port published on `127.0.0.1`.
- A host clock synchronized over NTP within 30 seconds of the clocks of the token issuers
  ([ADR-0091](../../docs/decisions/20261029-authz-agent-adr-0091-verify-tokens-before-policy-evaluation.md) R44).
- A Keycloak that the container can reach, with a client of the agent in the `cloud-common` realm that may use the
  client credentials grant.
- The base URL of the policy source that the agent pulls its policies from.
  [Policy source](../../README.md#policy-source) lists the sources the agent supports.

## Start the agent

1. Copy this directory to the host.
2. In `authz/providers/identity-provider.json`, replace `https://keycloak.example.com` with the address of your
   Keycloak. In `issuerTemplate`, it is the address that the `iss` claim of its tokens names, which the agent compares
   byte for byte; in `jwksUri`, it is the address that the container reaches Keycloak at. Where the path of a realm
   differs, such as `/realms/{realm}` without `/auth`, change it in both. The agent accepts the tokens of every realm of
   that Keycloak. It becomes ready once it has the keys of each realm in `readinessRealms`, and loads the keys of
   any other realm with the first token of that realm.
   [The tokens the agent accepts](../../components/authz-agent/README.md#the-tokens-the-agent-accepts) describes the
   file, which also takes an identity provider with a single issuer.
3. Put the client id of the agent in `secret/username` and its client secret in `secret/password`. The agent runs as
   uid 10001, so that uid has to be able to enter the directory and read each file in it, for example with
   `chmod 0400 secret/*`, `chmod 0500 secret`, and then `sudo chown -R 10001 secret`. Make sure uid 10001 belongs to
   no other account on the host, or set an unused uid with `user:` in `compose.yaml` and give that uid the same
   access instead
   ([ADR-0101](../../docs/decisions/20261110-authz-agent-adr-0101-run-in-a-container-runtime-without-kubernetes.md)
   R33).
4. In `agent.env`, set `AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL` to the token endpoint of the `cloud-common` realm and
   `AUTHZ_PAP_CLIENT_SOURCE_URL` to the base URL of the policy source. Over `http`, anyone on the network path can
   read the client secret and the token of the agent, and can send the agent keys, realms, or policies of their own.
   Give `jwksUri` in `authz/providers/identity-provider.json` and `AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL` the `https`
   scheme. Give `AUTHZ_PAP_CLIENT_SOURCE_URL`, `AUTHZ_TENANT_MANAGER_URL`, and `AUTHZ_ENTITLEMENTS_URL` the `https`
   scheme too wherever their service runs on another host or on a network that others share. A service without TLS of its own,
   such as `authz-policy-admin`, runs behind a proxy that terminates TLS, or on a network that only it and the agent
   share.
5. Start the agent and wait until it is ready:

   ```bash
   docker compose up --detach --wait
   ```

6. Check its state:

   ```bash
   curl http://127.0.0.1:8181/ready
   ```

   `/ready` answers 200 once the realms in `readinessRealms` have their keys and the first policies are loaded, and 503
   with the reason until then.

A value that the row of its variable in the [configuration table](../../components/authz-agent/README.md#configuration)
does not accept, such as `AUTHZ_PAP_CLIENT_PULL_INTERVAL=2s`, stops the start: the container exits with status 1,
Docker restarts it under the restart policy, and `docker compose up --wait` reports it as unhealthy.
`docker compose logs authz-agent` shows a line that names each such variable with the values it accepts. A
fault in a file under `authz/providers` stops the start in the same way, with a line that names the file.

After you change `agent.env` or `compose.yaml`, run `docker compose up --detach` again: it recreates the container with
the new settings. `docker compose restart` keeps the old ones.

## Trust a private CA

The agent trusts the public CAs of its image for the HTTPS servers it calls: Keycloak, tenant-manager, the policy
source, and the PIPs. To add the CA of your installation, put its PEM certificate in a `.crt`, `.cer`, or `.pem` file
in a directory `ca` beside `compose.yaml`. The user the agent runs as, uid 10001 or the one that `user:` sets, has to
be able to list `ca` and read each file in it, as for `secret` under [Start the agent](#start-the-agent): the
entrypoint skips a certificate it cannot read, and the agent starts without it. Leave `SSL_CERT_FILE` and `SSL_CERT_DIR`
unset
([ADR-0106](../../docs/decisions/20261123-authz-agent-adr-0106-trust-a-private-ca-through-the-system-roots.md) R5).
Then add a mount of that directory at `/tmp/cert` under `volumes`, and run `docker compose up --detach`:

```yaml
      - ./ca:/tmp/cert:ro
```

The entrypoint of the image builds the trust store at each start, from the CAs of the image and the certificates under
`/tmp/cert`, in the `tmpfs` directories that `compose.yaml` mounts (ADR-0106 R8). After you add, replace, or remove a
certificate under `ca`, or change its permissions, recreate the container without volumes from the earlier container
(ADR-0101 R33, ADR-0106):

```bash
docker compose up --detach --force-recreate --renew-anon-volumes
```

[Trusting a private CA](../../components/authz-agent/README.md#trusting-a-private-ca) describes which files the
entrypoint reads.

## TLS

The agent serves plain HTTP on both ports, so a reverse proxy in front of the public port, `8080`, terminates TLS.
`compose.yaml` publishes both ports on `127.0.0.1` alone, where a proxy that runs on the host reaches them. A proxy in
a container on the same host reaches the agent over the Compose network at `http://authz-agent:8080`, with no port
published for it: run it as a service in a Compose override file, or attach its container to the network
`authz-agent_default`. A load balancer on another host reaches the agent through that proxy over TLS, never through a
port of the agent published on another interface, since the agent reads the tokens of its clients over plain HTTP. A
port that Docker publishes bypasses the rules of ufw and firewalld, so keep both ports on `127.0.0.1`: the internal
port, `8181`, serves the metrics and the probes to anyone who reaches it.

## Stop and restart

`docker compose stop` gives the agent the 30 seconds that `stop_grace_period` sets. The entrypoint of the image passes
`SIGTERM` on after `SIGTERM_EXIT_DELAY` seconds, which `agent.env` sets to `0`, and the agent then takes up to 10
seconds to finish the requests in flight. `stop_grace_period` has to exceed `SIGTERM_EXIT_DELAY` by more than those 10
seconds, or Docker kills the agent before it stops.
[Stopping the agent](../../components/authz-agent/README.md#stopping-the-agent) describes the delay.

`restart: unless-stopped` restarts the agent when the process exits. Docker does not restart a container that its
healthcheck marks unhealthy, so the monitoring of the installation has to act on that state. The
agent reads the files under `authz/providers` at its start alone, so after a change there run
`docker compose restart authz-agent`.

## Settings

`agent.env` sets every variable of the [configuration table](../../components/authz-agent/README.md#configuration),
and the table describes each of them. Each holds its default or a placeholder, except `SIGTERM_EXIT_DELAY`, which this
example sets to `0` (see [Stop and restart](#stop-and-restart)).
