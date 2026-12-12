# Agent instructions

Create an issue with a type (`gh issue create --type Bug|Feature|Task`), not a `bug` or `enhancement` label.

The Rego in `policies/` holds the checks of the caller and of the subject's token that admit every check request.

For a fixed policy set, time and memory per request stay linear, up to a sort's log factor, in untrusted bytes from the
caller and PIPs. Reading a byte once per nesting level or per item of another array or object breaks that unless a limit
keeps it linear. Cost should stay polynomial in policy size. Input too big or too deep fails its request or load, not
the process.

With the tenant's shared declarations unchanged, adding a policy that provably cannot apply to a request must leave
the result, the calls to sources, and the amount of data prepared for that request unchanged. This applies to check,
bulk, and filter requests. When applicability is uncertain, keep the dependencies and check the values before
evaluation, whichever order the alternatives of an OR appear in.

The indexes of a record (`internal/regogen`) take every string, integer, and deep they hold from the record's
`termPool`, so a text that several indexes hold is one term, not a copy per index. Read through every field, the
record of a list of short strings keeps over 100 times the list's bytes in heap, and a copy per index multiplies that.
`TestTheFieldsOfARecordHoldEachTextInOneTerm` fails when an index builds its own term for a text another one holds.

The Limits section of `components/authz-agent/README.md` lists every limit a client or an operator meets. A new limit is a named constant whose doc comment ends with the sentence `The Limits section of components/authz-agent/README.md lists this limit.`, and a row in one of the tables in that section names the constant and its value. `go test .` at the module root fails when the two disagree.
It also fails when a constant named `max…`, `Max…`, or `Default…Timeout` has neither the sentence nor an entry with its reason in `notListed` of `limits_test.go`.

A test that measures how that cost grows with the size of the input builds only under `//go:build unix && complexity`.
`make complexity-tests` runs it, and `go test ./...` leaves it out.

A production installation serves at most 3 tenants and up to 10000 policies, a subject holds up to 1200 permissions, and
a bulk request carries 20 to 50 items. A request, bulk included, has a budget of 5 ms. Size designs, limits, and caches
for these numbers. In a review, leave out a cost that appears only beyond them, such as the start time of an
installation with 100 tenants. This covers cost only: a correctness defect, such as one tenant reading the policies of
another, stays in scope. A count that a caller or a PIP controls, such as the items of a bulk request, the bytes of a
PIP response, the tenants that requests name, or the realms in `iss` claims, needs a bound at any size.

Four known limits stay out of a review. The `failures` list of `/health` cuts each id to 64 bytes, so two sets whose ids
share their first 64 bytes show as one entry; a `policySetId` in the export is a 36-character UUID, so only ids legacy
never writes can collide. The same merging by the text cut to 64 bytes holds for the other failures of that list, such
as two undeclared PIPs whose names share their first 64 bytes. A fault of a mapping table is the exception: where the
cut shortens the name of its MAPPING PIP or its key, a SHA-256 suffix of the whole follows, longer where two faults
would still read the same, so two such faults do not merge. A bulk request whose iterate over the permission scope
compares the pass with the item's resource costs its items times the passes: 50 items and 32 passes take about 16 ms
against the 5 ms budget. An index of the passes by value would remove that cost (#421). A request to
`/check/resource/bulk/operations` whose policy compares two lists of the resource walks them once per operation: two
lists of 1200 elements take about 18 ms for one operation and 0.9 s for 50. A cache of the comparison per resource would
remove that cost (#430). A bulk request whose target ORs `subject allowed` with a failed PIP and a comparison of two
subject lists reads the comparison once per item: 50 items and 1200 permissions take about 54 ms. A membership form the
OPA rule index does not walk would remove that cost (#432).

Until the pull requests on tokens merge (#159, #168, #175, #201, #202, #203, #208, #279, #329, #330, #332, #338), a
review of another pull request leaves out findings about the subject's token, the agent's token, and M2M: those pull
requests change how a token is verified and what the verification returns, which every such finding depends on. A
finding set aside this way that a change leaves unmet goes to an issue, and the description of that change names the
issue under `Defers:`.

Tests: Go `testing` from the standard library, with `testing/synctest` for code that waits on goroutines or timers. testify is used only in `test/integration/testify` and `test/parity/suite`, and go-cmp only in `test/parity/suite`; new tests elsewhere use neither. Mutation: mutago, through `make mutation-diff`.

For a branch that changes Go code outside `test/`, run `make mutation-diff` after `git fetch` and act on the report it prints. Do not run mutago with `--update-baseline`.

It mutates the lines changed since the merge base with `MUTATION_BASE`, `origin/main` by default. When the base of the pull request is another branch, as for a stacked pull request, or when `origin` is a fork, pass the base branch of the upstream repository, such as `MUTATION_BASE=upstream/main`.
