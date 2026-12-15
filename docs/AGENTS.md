# Agent instructions for docs

## Numeric limits and timeouts

Apply these rules to numeric limits and timeouts in ADR rules and open points under `docs/decisions/`, in production
code or Helm charts (outside tests), and in `## Limits` tables or configuration sections of
`components/<service>/README.md`. For ADRs, these rules apply to new rules, existing rules whose requirements change,
and any open point that is added, edited, resolved, or tied to a changed rule. In an ADR already merged on the default
branch, leave rules whose requirements do not change and unrelated open points as they are. Do not rewrite a merged ADR
solely to move numbers out.

When an ADR rule defines a numeric limit or timeout, include its number only when an external contract, a security or
compatibility requirement, or a cross-component invariant requires that specific value (not merely that a bound exists).
Examples include an externally contracted `Retry-After` delay on HTTP `503`, JWT clock-skew leeway, and a policy-set
nesting depth shared between `authz-policy-admin` and `authz-agent`.

For any other limit or timeout in an ADR rule or open point, omit the number from the rule and neither add nor retain
an open point for that number. That rule applies to operational, resource, and timing limits that maintainers can adjust
in production code or Helm charts. Examples include a timeout on an outgoing HTTP request, a memory cap on decoded
responses, and a concurrency cap on background workers. When an ADR rule omits the number of a limit or timeout, state
the behavioral requirement in the rule instead. Specify that a bound exists and what it covers, any outer deadline or
budget it must stay within (if one applies), and the behavior when the limit is exceeded or not met, or the timeout
expires. When an ADR rule references a production-installation scale limit or request budget from `AGENTS.md` as an
outer constraint, cite `AGENTS.md` without repeating its numbers.

When implementing or documenting an operational, resource, or timing limit or timeout whose number no ADR rule fixes,
keep its value in production code or a Helm chart, as a named constant where the language allows one. Record that value
in a row of a `## Limits` table in `components/<service>/README.md` for each service it governs, and name the code
constant when one exists. When implementing or documenting such a limit or timeout exposed by a startup setting or chart
value, keep or add its configuration entry in addition to the `## Limits` row. Document a startup setting in the
service's configuration section (such as `## Configuration` in `components/authz-agent/README.md` or
`## Environment variables` in `components/authz-policy-admin/README.md`), and document a chart value in
`helm-templates/<service>/values.yaml` and its `values.schema.json`. When adding or updating a `## Limits` table in
`components/<service>/README.md`, back every row naming a code constant with a test checking that the constant exists
and matches the table value.

Where an ADR rule fixes the number of a limit or timeout, state that number in one owning rule only. Other ADR rules
cite the owning rule (such as `ADR-0095 R7`, per `docs/decisions/README.md`) without repeating the number. A limit or
timeout whose number an ADR rule fixes needs no `## Limits` entry. If an entry under `## Limits` in
`components/<service>/README.md` refers to such a limit or timeout, cite the owning ADR rule instead of repeating the
number, and do not name a code constant in that entry.
