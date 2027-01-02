# Agent instructions

Create an issue with a type (`gh issue create --type Bug|Feature|Task`), not a `bug` or `enhancement` label.

Every check route is registered through `admission.route` in `components/authz-agent/internal/server/admission.go`, which
verifies the token of the caller with `internal/token` before the request body is read. Every check request then passes
`admission.admit`, which verifies the token of the subject, before a policy is evaluated.

For a fixed policy set, time and memory per request stay linear, up to a sort's log factor, in untrusted bytes from the
caller and PIPs. Reading a byte once per nesting level or per item of another array or object breaks that unless a limit
keeps it linear. Cost should stay polynomial in policy size. Input too big or too deep fails its request or load, not
the process.

With the tenant's shared declarations unchanged, adding a policy that provably cannot apply to a request must leave
the result, the calls to sources, and the amount of data prepared for that request unchanged. This applies to check,
bulk, and filter requests. Only the targets of a node and of the nodes above it decide that a policy cannot apply; a
condition does not. When applicability is uncertain, keep the dependencies and check the values before evaluation,
whichever order the alternatives of an OR appear in.

The fields of a record (`internal/regogen`) take every string and integer they hold from the record's `termPool`, so a
text that several fields hold is one term, not a copy per field. Read through every field, the record of a list of
short strings keeps over 20 times the list's bytes in heap, and a copy per field multiplies that.
`TestTheFieldsOfARecordHoldEachTextInOneTerm` fails when a field builds its own term for a text another one holds.

A test that measures how that cost grows with the size of the input builds only under `//go:build unix && complexity`.
`make complexity-tests` runs it, and `go test ./...` leaves it out.

A production installation serves at most 3 tenants and up to 10000 policies, a subject holds up to 1200 permissions, and
a bulk request carries 20 to 50 items. ADR-0115 sets the latency targets by the number of entries a source returns. Size
designs, limits, and caches for these numbers and targets. In a review, leave out a cost that appears only beyond them,
such as the start time of an installation with 100 tenants. This covers cost only: a correctness defect, such as one
tenant reading the policies of another, stays in scope. A count that a caller or a PIP controls, such as the items of a
bulk request, the bytes of a PIP response, the tenants that requests name, or the realms in `iss` claims, needs a bound
at any size.

Where the target, the condition, and the predicates of a policy disagree with each other, or its predicates in different
dialects do, the policy author is responsible, not authz-agent
([ADR-0099 R11](docs/decisions/20261107-authz-agent-adr-0099-filter-as-a-check-of-each-row.md)). Do not report such a
disagreement as a defect, and do not add code that guards against it beyond ADR-0099 R5 and ADR-0099 R15. A predicate
that the agent itself negates, substitutes, or combines wrongly is a defect.

When adding, changing, documenting, or reviewing a limit, timeout, or interval that a service applies in its own code,
read [Numeric limits and timeouts](docs/AGENTS.md#numeric-limits-and-timeouts). It says where the number is documented
and which constants `go test .` at the module root checks.

Eight known limits stay out of a review. A change that makes the decision time of a request in one of these forms longer
stays in scope. The `failures` list of `/health` cuts each id to 64 bytes, so two sets whose ids share their first 64
bytes show as one entry; a `policySetId` in the export is a 36-character UUID, so only ids legacy never writes can
collide. The same merging by the text cut to 64 bytes holds for the other failures of that list, such as two undeclared
PIPs whose names share their first 64 bytes. A fault of a mapping table is the exception: where the cut shortens the
name of its MAPPING PIP or its key, a SHA-256 suffix of the whole follows, longer where two faults would still read the
same, so two such faults do not merge. A bulk request whose iterate over the permission scope compares the pass with the
item's resource costs its items times the passes: with one bulk worker, 50 items and 32 passes take about 15 ms and miss
the target of ADR-0115 R1. An index of the passes by value would remove that cost (#421). A bulk request costs its items
times the different resource attributes that the applicable policies compare with a literal, with an attribute of the
subject, or with each other: with one bulk worker, 50 items and 100 policy sets that each compare another attribute with
`subject.id` take up to 65 ms, and 100 policies such as `resource.a1 == resource.b1` take about 70 ms. A check over
policies that each compare another pair of resource attributes with `<`, `<=`, `>`, or `>=` costs the square of the
number of those policies: 400 of them for one resource type take about 22 ms (#527). A bulk request does again for every
item, or for every operation of an item, work on a value that the items share: it walks the passes of an iterate whose
rules also test the operation, the type, or an attribute of the item, encodes the roles that a PIP request sends, hashes
a long list of the resource, and compares a PIP answer that the items share with each pass. With one bulk worker, 50
items and 32 passes take 17 to 20 ms, and 50 items that send 1200 roles to a PIP take up to 19 ms (#595).

The other three concern a policy set with an iterate. A bulk request searches the passes also for the items whose
operation or resource type rules the set out, when the target of the set reads a PIP: once per different combination of
PIP fields the items read, so 50 items and 32 passes take up to 10 ms, and up to 60 ms when every item reads another
combination (#530). The remaining two are exceptions to the rule above on a policy that provably cannot apply, for a set
with an iterate and for a policy inside one. Such a set whose own target reads a failed PIP can leave `subject allowed`
or `subject denied` unknown for an operation that the targets below the set rule out, and the request that asks is
denied (#528). A policy inside an iterate whose target compares a value of the pass and a PIP before the operation or
the type that rules it out can make a check or filter request call that PIP, and any such policy can change the order in
which the applicable policies are evaluated, and with it which of their own PIPs are called (#529). The last of these
happens outside an iterate too: a policy for another operation or type that holds the same condition over PIPs as an
applicable policy can change which PIPs of that policy are called, and with them the reason of a denial. A request that
such a policy allows, or a bulk item whose decision differs from its single check, stays in scope.

authz-agent runs with the chart in `helm-templates/authz-agent` and without it: in an OCI container runtime
([ADR-0101](docs/decisions/20261110-authz-agent-adr-0101-run-in-a-container-runtime-without-kubernetes.md)) or from the
operator's own manifests. Where the chart sets a default for an agent variable, checks its value, or normalizes it,
[ADR-0107 R1](docs/decisions/20261125-authz-agent-adr-0107-agent-checks-its-own-settings.md) and ADR-0107 R3 state what
the agent does with that variable. Anything else Kubernetes or the chart gives the running agent, such as a probe or a
mounted secret, needs a row in ADR-0101 R33. A review reports a change that departs from ADR-0107 R1 or ADR-0107 R3, and
a change that adds such a thing, or makes the agent use one, without a row in ADR-0101 R33. Values that only Kubernetes
reads, such as labels, need nothing. A chart value that has no row in the agent's settings table (ADR-0107 R4) and from
which the chart computes agent variables, such as a parameter the platform's deployer passes to every service, is an
input of the chart alone: without the chart, the operator sets those variables. A new input of this kind says why the
agent cannot read the value itself.

Tests: Go `testing` from the standard library, with `testing/synctest` for code that waits on goroutines or timers. testify is used only in `test/integration/testify`, `test/parity/suite`, and `test/suitecheck`, and go-cmp only in `test/parity/suite`; new tests elsewhere use neither. Mutation: mutago, through `make mutation-diff`.

For a branch that changes Go code outside `test/`, run `make mutation-diff` after `git fetch` and act on the report it prints. Do not run mutago with `--update-baseline`.

It mutates the lines changed since the merge base with `MUTATION_BASE`, `origin/main` by default. When the base of the pull request is another branch, as for a stacked pull request, or when `origin` is a fork, pass the base branch of the upstream repository, such as `MUTATION_BASE=upstream/main`.

## Design choices

The preferences below apply by default to a design, to code, to an ADR you write or update, and to a review. A
requirement, an ADR, another rule of this file, or compatibility with legacy access-control as
[ADR-0097](docs/decisions/20261107-authz-agent-adr-0097-departures-from-legacy.md) defines it outranks them, and a shape
that one of these prescribes is not a defect under this section. Where a rule you write or change in an ADR departs from
them, the record says why. A choice that no rule of [the decision records](docs/decisions/README.md) states is left to
the implementer, and these preferences guide it.

Prefer a convention of Kubernetes, Helm, or OIDC, a widely used library, or a built-in mechanism over code written for
authz-agent.

Name a setting so that a security engineer or an SRE understands it without the source code: the term that the standard
or the widely used identity providers use (`issuer`, `audience`, JWKS, the JWT claim name), or the setting's effect
where no such term exists. A setting that applies to every token issuer takes a name that fits Kubernetes service
account tokens, Keycloak, and GCP, AWS, and Azure identity tokens alike: `issuer`, not `keycloakRealm`. A setting that
exists for one provider only, such as the realms of a Keycloak, may carry that provider's name.

Model a configuration or an API so that an invalid value or combination cannot be written. Prefer one enum with a closed
set of values over several boolean flags that must agree, and type and parse a setting that holds an integer as an
integer, not as a string. Where the format cannot rule a value or combination out, the fail-fast rule below decides
where it is rejected.

Fail fast: report a defect in the code, the configuration, or a policy at the earliest point that can detect it. The
points, from earliest, are compilation, the chart's values schema, the install or the start of the agent, the load of
the policies, and only last the first request that needs the setting. Name the setting or the policy in the error. A
defect in this sense is one that the text of the code, the configuration, or a policy shows by itself, such as a
malformed URL. A dependency that does not answer, or answers without the data, such as a JWKS endpoint, an absent realm,
or the policy source, is not one: the agent keeps running, and its liveness does not depend on that dependency
([ADR-0091 R18](docs/decisions/20261029-authz-agent-adr-0091-verify-tokens-before-policy-evaluation.md)).

Prefer one general rule over a list of special cases, so that an operator can predict the behavior from the
configuration. When fixing a defect, name its class in words that also describe a second input, and make the fix and its
test cover that input too. A defect that no other input can reach, such as a typo in a message, is fixed where it was
reported.
