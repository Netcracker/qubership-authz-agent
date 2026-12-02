# Trust a private CA only through the system roots of the agent's image

## Status

Proposed

<!-- markdownlint-disable-next-line MD001 -->
#### Owner

kichasov

#### Participants and approvers

- The project architect (`mr-joom`) approves this record. The decision was agreed with the architect on 2026-11-20,
  and its open points were settled with the architect on 2026-11-25.
- The owner of the policy decision code (`vlsi`) reviews this record.
- The Netcracker/qubership-authz-agent maintainers (kichasov).

#### Related ADRs

- [authz-agent-ADR-0091: Verify tokens before policy evaluation against the keys of trusted issuers](20261029-authz-agent-adr-0091-verify-tokens-before-policy-evaluation.md):
  ADR-0091 R14, under which the agent becomes ready only with the policy snapshots, a usable key of every required
  source, and the default tenant.
- [authz-agent-ADR-0093: Take the tenant of a decision from the verified user token, then from the request](20261029-authz-agent-adr-0093-tenant-of-a-decision.md):
  the term Policy source.
- [authz-agent-ADR-0094: Accept Kubernetes service account tokens from the namespaces of the installation](20261029-authz-agent-adr-0094-kubernetes-service-account-tokens.md):
  the term Token for the API server, and ADR-0094 R31, which turns off the service-account volume of the Pod and which
  this record keeps. This request deletes ADR-0094 R2, which mounted the cluster CA and which R2 of this record
  replaces, and points the ADR-0094 term Cluster CA at the term of this record.
- [authz-agent-ADR-0104: Describe the two trusted providers in a fixed directory of provider files](20261123-authz-agent-adr-0104-trusted-provider-files.md):
  the requests for the keys of a provider (ADR-0104 R23), whose CA this record decides, ADR-0104 R6, under which a
  provider file with the member `caFile` stops the start and which makes the provider `kubernetes` a `single` provider,
  ADR-0104 R25, under which every `single` provider is a required source, and ADR-0104 R28, under which that provider
  loads its keys from the API server while the Pod holds the token for the API server.
- [authz-agent-ADR-0105: Let an operator override parts of the trusted providers through the Helm chart values](20261123-authz-agent-adr-0105-providers-through-chart-values.md):
  ADR-0105 R2, the provider `kubernetes` in every installation, and ADR-0105 R5, which by default loads the keys of
  that provider from the API server at an in-cluster address.
- [authz-agent-ADR-0101: Run the agent from its image in a container runtime without Kubernetes](20261110-authz-agent-adr-0101-run-in-a-container-runtime-without-kubernetes.md):
  the container target, on which R1 and R6 hold as on Kubernetes.

## Context

Some servers that the agent calls over HTTPS present certificates that a private CA signs. The Kubernetes API server
presents a certificate that the cluster CA signs. The platform's deployer creates the Secret `defaultsslcertificate` in
every application namespace and puts the CAs it is given into it. It passes the name of that Secret to every service as
`SSL_SECRET`, unless the environment names another Secret, and the MD5 of its bundle as `CERTIFICATE_BUNDLE_MD5SUM`
([#344](https://github.com/Netcracker/qubership-authz-agent/issues/344)).

The platform's images take a private CA from `/tmp/cert`: the entrypoint of the base image `qubership-core-base` adds
the certificates in the `.crt`, `.cer`, and `.pem` files under `/tmp/cert` to the trust store of a container that it
starts ([#319](https://github.com/Netcracker/qubership-authz-agent/issues/319#issuecomment-7096026256)).

## Decision

We will verify every HTTPS request of the agent against the system roots alone. A private CA reaches the agent by
joining those roots, never through a setting of the agent.

### Terms

- **System roots**: the certificates that the agent's process takes from its container through the environment variables
  `SSL_CERT_FILE` and `SSL_CERT_DIR` to verify the certificate of a server, as opposed to a CA that a request or a
  setting of the agent names.
- **Cluster CA**: the CA that signs the certificate of the Kubernetes API server. The key `ca.crt` of the ConfigMap
  `kube-root-ca.crt` in the agent's namespace holds it.
- **Provider file**, **provider `kubernetes`**, **Kubernetes token**, **required source**, **in-cluster address**: as
  ADR-0104 defines them.
- **Container target**: as ADR-0101 (#235) defines it.
- **Token for the API server**: as ADR-0094 defines it.
- **Policy source**: as ADR-0093 defines it.

### Rules

#### The agent

- **R1** (`keys`, `client`, `startup`, `policy`, `chart`). Every HTTPS request that the agent sends verifies the
  server's certificate against the system roots and against no other CA.

#### The image

- **R6** (`image`, `startup`, `container`). While the environment variables `SSL_CERT_FILE` and `SSL_CERT_DIR` of the
  agent's container keep the values that the image sets, the system roots hold the CA certificates that the image of the
  running container ships and the PEM certificates in the files directly in `/tmp/cert` that the agent's process can
  list and read, as those files are when the container starts, and no other certificate. A symbolic link directly in
  `/tmp/cert` counts as the file that it points to, and a file in a subdirectory of `/tmp/cert` counts only through a
  symbolic link directly in `/tmp/cert` that points to it.

#### The chart

- **R2** (`chart`). On Kubernetes, the chart puts the cluster CA into a file directly in `/tmp/cert`. The agent's
  process can list `/tmp/cert` and read that file. The content of that file follows the key `ca.crt` of the ConfigMap
  `kube-root-ca.crt` as the kubelet updates a mounted ConfigMap.
- **R4** (`chart`). When `SSL_SECRET` names a Secret, the chart puts each key of that Secret into a file directly in
  `/tmp/cert`, except a key whose file would take the place of the file of R2: R2 takes precedence over R4. The agent's
  process can read each such file, and the content of each such file follows its key as the kubelet updates a mounted
  Secret. A value of `SSL_SECRET` that is not empty and names no Secret in the agent's namespace keeps the Pod from
  starting.
- **R5** (`chart`). The chart puts no file into `/tmp/cert` other than those of R2 and R4, leaves `SSL_CERT_FILE` and
  `SSL_CERT_DIR` at the values that the image sets, and changes the system roots in no other way.
- **R7** (`chart`). When `SSL_SECRET` names a Secret, the agent's Pod template sets the environment variable
  `CERTIFICATE_BUNDLE_<SSL_SECRET>_MD5SUM` to the value of `CERTIFICATE_BUNDLE_MD5SUM`, so an upgrade that changes that
  value recreates the agent's Pods. In that name, `<SSL_SECRET>` stands for the value of `SSL_SECRET` as written.

### Justification

One set of CAs serves every request and every target, so the code holds no CA setting per request, and a PIP, the policy
source, and tenant-manager trust a private CA the same way as Keycloak and the API server (R1).

R1 removes every CA setting of the agent, so on Kubernetes the chart puts the CAs that the agent needs into `/tmp/cert`
(R2, R4), and R6 makes them part of the system roots. The chart writes the provider `kubernetes` in every installation
(ADR-0105 R2), so the agent accepts Kubernetes tokens in every installation on Kubernetes. That provider loads its keys
from the API server at an in-cluster address by default (ADR-0105 R5), and always while the Pod holds the token for the
API server (ADR-0104 R28). The cluster CA signs the certificate of the API server, so every installation on Kubernetes
gets the cluster CA (R2). An installation whose values move the keys away from the API server gets it too, and every
HTTPS request there trusts the cluster CA, a cost the Negative consequences accept. The ConfigMap `kube-root-ca.crt` is
in every namespace and holds the CA that the service-account volume of a Pod gets, so the agent needs no service-account
volume, which ADR-0094 R31 turns off (R2).

The deployer passes `SSL_SECRET` to every service, so the agent trusts the CAs of the platform's servers with no setting
of its own, and a server that an https URL names is trusted from the first start of the agent's container after the
deployer has put its CA into that Secret and the CA has reached `/tmp/cert` (R4, R6). The CAs of the platform's servers
reach the agent that way, so the chart adds no CA under the platform's setting `INTERNAL_TLS_ENABLED` (R5).

The provider `kubernetes` is a required source (ADR-0104 R6, R25). While it loads its keys from the API server, as at
the default address of ADR-0105 R5, a key of the Secret of `SSL_SECRET` whose file took the place of the cluster CA's
would keep the agent from loading those keys and from becoming ready (ADR-0104 R25, ADR-0091 R14). So R4 gives R2
precedence (R4).

The image and the agent build the system roots on every target, so one rule states what they hold on Kubernetes and on
the container target alike (R6). They follow `/tmp/cert` as it is when the container starts, so a CA removed from
`/tmp/cert` stops being trusted at the next start of the container on both targets, a restart after a crash or a failed
liveness probe included, and a CA withdrawn after a compromise needs no new Pod. The agent takes them when it starts
rather than at its first HTTPS request, so that moment does not depend on when the request comes (R6). They hold the CA
certificates of the running image, so an upgrade of the image brings its public CAs, and they hold no other certificate,
so the image and the listing of `/tmp/cert` show every certificate that the agent trusts (R6). Every file directly in
`/tmp/cert` counts whatever its name, and a symbolic link counts as its target, because the chart puts every key of a
Secret there whatever its name and Kubernetes mounts those keys as symbolic links (R4, R6). The agent's process takes
the system roots through the two variables that R6 names, so R6 holds while they keep the values that the image sets:
the chart leaves them at those values (R5), and on the container target the operator, who owns the environment of the
container, does the same (#235). A file that the process cannot list or read adds nothing to the system roots, so the
chart makes `/tmp/cert` listable and its files readable (R2, R4), and on the container target the operator does (#235).

The system roots follow `/tmp/cert` only when a container starts (R6), and the deployer passes a new
`CERTIFICATE_BUNDLE_MD5SUM` when the bundle of `defaultsslcertificate` changes, so the new Pods trust the new CAs (R7).
R7 names the variable `CERTIFICATE_BUNDLE_<SSL_SECRET>_MD5SUM`, as the architect decided on 2026-11-25 (#344).

### Alternatives considered

- **A1. Name a CA per request: `keycloak.caFile`, a `caFile` per provider, a file with the cluster CA, and the CA in
  `CERTIFICATE_FILE_PATH` read by the agent.** Rejected by R1: each kind of request would need a CA setting of its own,
  and the PIPs have none.
- **A2. Take the cluster CA from the service-account volume of the Pod at
  `/var/run/secrets/kubernetes.io/serviceaccount`.** Rejected by ADR-0094 R31, which turns that volume off.
- **A6. Add the internal CA to the system roots under the platform's setting `INTERNAL_TLS_ENABLED`.** The internal
  CA is the `ca.crt` of the Secret `<SERVICE_NAME>-tls`, where `<SERVICE_NAME>` is the chart value `SERVICE_NAME`.
  Rejected by R5: the CAs of the platform's servers reach the agent through the Secret of `SSL_SECRET` (R4).
- **A7. Let a certificate of the Secret of `SSL_SECRET` take the place of the cluster CA.** Rejected by R4: while the
  provider `kubernetes` loads its keys from the API server, the agent would load none of them and would not become
  ready.
- **A8. Name the Secret with the CAs in a chart value of the agent's own, `CA_CERTIFICATES_SECRET`, instead of
  `SSL_SECRET`.** Rejected by R4: an installation by the deployer would trust none of the environment's CAs until an
  operator set that value, while the deployer already passes `SSL_SECRET` to every service.
- **A9. Keep the system roots of an earlier start of the container until the Pod is recreated, as copies of the CAs in
  an `emptyDir` do.** Rejected by R2, R4, and R6: a CA removed from the Secret after a compromise would stay trusted
  after a restart of the container, and the two targets would stop trusting it at different moments.
- **A10. Take only the files in `/tmp/cert` whose names end in `.crt`, `.cer`, or `.pem`, as the entrypoint of the base
  image does.** Rejected by R6: R4 puts every key of the Secret into `/tmp/cert` whatever its name, and the chart does
  not know the keys of that Secret.
- **A11. Take the system roots at the first HTTPS request of the agent, as a Go program does by default.** Rejected by
  R6: a CA written into `/tmp/cert` after the start and before that request would be trusted without a restart.

## Consequences

Negative:

- On Kubernetes, every HTTPS request of the agent trusts the cluster CA, not only the request to the API server. A
  certificate that the cluster CA issues for any other host that the agent calls passes verification on the agent's
  requests to that host.
- The requests that carry the token for the API server trust every certificate of the system roots, not the cluster CA
  alone. A certificate for `kubernetes.default.svc` that a certificate of the Secret of `SSL_SECRET` issues, or that the
  Secret holds itself, passes verification, and its holder can receive that token.
- A change of the CAs, a removal included, takes effect at the next start of the agent's container (R6). An upgrade that
  changes `CERTIFICATE_BUNDLE_MD5SUM` recreates the Pods, and their new containers read `/tmp/cert` as it is then (R6,
  R7). A change of the cluster CA in the ConfigMap `kube-root-ca.crt`, or of the Secret of `SSL_SECRET` outside the
  deployer, reaches `/tmp/cert` once the kubelet writes it, which can take a minute. It takes effect at the next start
  of each container of the agent after that write. `kubectl rollout restart` recreates the Pods, which start with
  `/tmp/cert` as it is then. Until each container starts again, the agent trusts the certificates of its earlier start.
- An operator who changes `SSL_CERT_FILE` or `SSL_CERT_DIR` in the agent's container changes the certificates that the
  agent trusts, and R6 then no longer applies.
- A file in `/tmp/cert` that the agent's process cannot list or read, or a file that holds no PEM certificate, such as
  one with a certificate in DER, adds nothing to the system roots, and the agent reports no error (R6).
- A key of the Secret of `SSL_SECRET` that holds a certificate other than a CA, such as the certificate of a server,
  adds that certificate to the system roots too (R4, R6), and a key that holds a private key, such as `tls.key`, is
  readable in the agent's container (R4).
- A key of the Secret of `SSL_SECRET` whose file would take the place of the cluster CA's is left out of `/tmp/cert`
  (R4).

Follow-ups:

- #235 adds the layer `container` to the reading guide, replaces ADR-0101 R35 with a citation of R6, gives the operator
  the duty to leave `SSL_CERT_FILE` and `SSL_CERT_DIR` at the values that the image sets and to make `/tmp/cert`
  listable and its files readable to the agent's process, and drops what ADR-0101 says about how the image builds the
  system roots: the entrypoint, the tmpfs at the paths of the trust store, and the limits on file names. Whichever of
  #235 and this change merges second adds the tag `container` to R6 and links the two records to each other's files
  under Related ADRs.
- The section on trusting a private CA that #250 adds to `components/authz-agent/README.md`, and its comment on
  `SSL_SECRET` in `helm-templates/authz-agent/values.yaml`, name the Secret of R4, the files in `/tmp/cert` that R6
  counts, the moment of R6, and the cluster CA of R2 once the chart puts it into `/tmp/cert`.
- #344 checks on a stand which keys `defaultsslcertificate` holds, because R4 puts every key into `/tmp/cert`.
