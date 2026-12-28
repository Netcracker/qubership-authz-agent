# Architecture decision records

The records in this directory state what the agent and authz-policy-admin must do and why. Records from ADR-0091 on use
numbered rules, so that a person or an agent can check a change against each rule. ADR-0083 has numbered rules too,
beside operator definitions in prose. The other earlier records are prose, so the walk of "Check a change" does not
reach them: read a change of `internal/jsonpath` against ADR-0082, a change of the reader of the policy export against
ADR-0090, and a change of a comparison against the operators of ADR-0083.

## Read a record with numbered rules

- **Terms** define the words the rules depend on. A term keeps one meaning in every record. ADR-0104 defines the words
  for providers, realms, sources, issuers, and the two kinds of token, and ADR-0091 the words for keys and loads, which
  the other records share.
- **R1, R2** are the rules. Each record numbers its own rules. A number is never reused, so a rule added later can sit
  out of order under its topic.
- **A1, A2** are rejected alternatives. Where a rule of the record forbids one, the alternative names that rule, and
  code that implements it violates the rule. An alternative that names no such rule only explains the choice.
- **O1, O2** are open points: questions a record does not settle yet. A record with an open point cannot be accepted.
- **Negative** consequences are costs the decision accepts, so they are not defects.

Cite a rule or another numbered element of a record, such as a premise, a goal, an alternative, or an open point, by its
whole address, because a search for the address has to find every text that depends on it. The form holds in the records,
code comments, documentation, commit messages, and descriptions:

- The address is the record and the number, as `ADR-0091 R22`. Inside its own record the number alone is enough, except
  under **Related ADRs** and in a series that also names an element of another record.
- Each element of a series gets its own address, as `ADR-0091 R17, ADR-0091 R18, and ADR-0091 R19`: never write a range,
  or the record once for several numbers.
- An address stays on one line, with one space between the record and the number. Where the citation is a link, the link
  text is the whole address.

A rule names the layer where its check runs, or several layers, in parentheses:

| Layer | Holds | Code |
| --- | --- | --- |
| `keys` | The provider files, reading and holding signing keys | `internal/token/keys`, `api/provider-file.v1.schema.json`, `api/examples/provider-file` |
| `verify` | The check of one token and its result | `internal/token/verify` |
| `namespaces` | The topology file and the allowed namespaces | `internal/token/namespaces` |
| `handler` | Each request before policy evaluation, and the responses of the check routes | `components/authz-agent/internal/{legacy,server}`, `api/openapi.yaml` |
| `startup` | Settings read at start, readiness, and liveness | `components/authz-agent/internal/` packages, `components/authz-agent/main.go` and `config.go`, and the `## Configuration` section of `components/authz-agent/README.md` |
| `client` | Outgoing calls, the policy pull, and the agent's token | `components/authz-agent/internal/{m2m,pull}`, `internal/pips`, `internal/tenant`, `internal/token/outbound`, `internal/httpclient`, `internal/regobuiltins`, and the source calls in `internal/regogen` (the last three added by PR #205) |
| `policy` | The policies and the input they read | `policies/` |
| `chart` | The Helm chart and its values schema | `helm-templates/authz-agent` |
| `image` | The image of the agent and its entrypoint | `build/authz-agent` |
| `container` | The Compose example, the page for running the agent without Kubernetes, and the links to that page | `deploy/docker`, and the links to `deploy/docker/README.md` in `README.md` and `components/authz-agent/README.md` |
| `translate` | The translation of a tenant's policy data into the module that decides its requests | `internal/legacyvalue`, `internal/policyir`, `internal/regobuiltins`, and `internal/regogen` (added by PR #205) |
| `snapshot` | Building, publishing, and rejecting a tenant's snapshot, and its state in `/health` | `components/authz-agent/internal/snapshot` (added by PR #205) |
| `parity` | The parity suite, its goldens, and the departures it accepts | `test/parity` |
| `docs` | The documentation of a release | `docs/`, the `README.md` of each component |
| `policy-admin` | The service that stores tenant configurations and serves them: its routes, storage, and background work | `components/authz-policy-admin` |

A layer says where to look first, and a path can belong to several layers. Another layer may meet a rule, provided the
behavior the rule states holds.

A record with status `Proposed` is the intended design, and a change is checked against each one whose rules it touches.
An accepted record binds the code on `main`, and a statement a `Proposed` record replaces stays in force for code that
no change has moved to that record.

Anything no rule states is the implementer's choice.

## Name the rules of a change

A pull request that changes code under a record says which rules it covers, in its description:

```text
Implements: ADR-0092 R6; ADR-0092 R21; ADR-0091 R54.
Defers: ADR-0091 R38 to #208; ADR-0095 R2 to the wiring change.
```

`Defers` names the pull request or the change that will bring the rule. A deferred rule takes the alternatives it
rejects with it, so a change that defers ADR-0091 R21 does not violate ADR-0091 A3.

## Check a change

1. Read the `Implements` and `Defers` lines. They are claims, so they guide the check and settle only the deferred
   rules.
2. Walk every rule of the layers the change touches, named or not. A missing line shows in no diff, so this walk finds
   the rule a change forgot.
3. Give each rule one verdict, and group the rows by root cause in the report, because one defect can break several
   rules.

| Verdict | Meaning |
| --- | --- |
| Conforms | The code meets the rule. |
| Violates | The change touches the rule and does not meet it. Code that implements an alternative that the rule rejects counts too. |
| Deferred | The change names the rule under `Defers`. |
| Not touched | The change does not touch the rule. |
| Cannot tell | The rule does not decide the case, or an open point covers it. |

A change touches a rule when it adds or changes code that runs in the case the rule describes, or names the rule under
`Implements`. A defect in unchanged code that the change only moves or calls is not touched, and the report names it
apart.

Where two verdicts could apply, `Deferred` wins over the others, and `Cannot tell` wins over `Violates`.
