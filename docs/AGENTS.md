# Agent instructions for docs

## Numeric limits and timeouts

These rules cover the limits, timeouts, and intervals that a service applies in its own code, such as a cap on a request
body, an outgoing HTTP timeout, or the interval between two reloads. Limits, timeouts, and intervals in tests are out of
scope. So are the values that Kubernetes applies, such as probe timeouts, CPU and memory resources, and autoscaler
periods. They stay in the chart.

### In ADRs

An ADR rule states the number of a limit, timeout, or interval only when one of these holds:

- A client, another component, or an external specification relies on that exact value, so that changing it in one
  place alone breaks callers or violates the specification. An example is a policy-set nesting depth that
  `authz-policy-admin` and `authz-agent` share.
- The number itself determines whether a credential is valid, as the JWT clock-skew leeway does.
- The number equals or is computed from another limit, timeout, or interval, or another one is computed from it, and
  at least one of them is externally observable or fixed by an ADR rule. `Retry-After` on a 503 (ADR-0095 R7) equals
  the interval between two loads of keys (ADR-0091 R31), so each of those two rules states its number.

A cap that only bounds work or memory, such as the size of a response or of a bulk request, does not qualify, even when
security requires the cap. When in doubt, leave the number out. An ADR rule that only refers to a number fixed by
another ADR rule cites the owning rule without repeating the number.

For any other limit, timeout, or interval, the rule states that a bound exists, what it covers, the outer deadline or
budget it stays within, if any, and, for a limit or timeout, what happens when it is exceeded. The missing number is not
an open point. When a rule refers to the scale in `AGENTS.md` or to a latency target of ADR-0115, cite the source
without repeating its numbers.

Apply these ADR rules to new rules, to rules whose requirements change, and to the open points of both. Do not rewrite
a merged ADR only to move numbers.

### In code and READMEs

In code, keep the number of a limit, timeout, or interval in a named constant. A change that implements, alters, or
documents one in code or service documentation also records its number for each service that uses it:

- If a startup setting or a chart value controls the limit, timeout, or interval, state its default where that setting
  is documented. Document a startup setting's default in the configuration section of `components/<service>/README.md`.
  Where a chart value sets a default, document it in the chart's `values.yaml` and `values.schema.json`.
- Otherwise, state the number in the `## Limits` table of `components/<service>/README.md`, and add the table if it is
  missing. If an ADR rule fixes the number, name the rule in an HTML comment in the row: `<!-- ADR-0095 R7 -->`.

The table of a service other than `authz-agent` may be incomplete, and no test has to compare it with the code. Add rows
only for the limits, timeouts, and intervals that the change touches.

The `## Limits` section of `components/authz-agent/README.md` lists every limit and timeout of `authz-agent` that a
client or an operator meets. One that a setting controls has a row there as well as its default where the setting is
documented. Its row names the constant and its value, and the doc comment of the constant ends with the sentence
`The Limits section of components/authz-agent/README.md lists this limit.`

`go test .` at the module root fails when these rows and constants disagree. It also fails when a constant of any
service or package of the root module is named `max…`, `Max…`, or `Default…Timeout` and has neither the sentence nor an
entry in `notListed` of `limits_test.go`. The entry gives the reason why the section leaves the constant out: it belongs
to another service, or no client or operator meets it.

A change that touches only ADRs or other documents under `docs/` leaves code, chart files, and service READMEs
as they are.
