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
documents one in code or service documentation also records its number for each service that uses it. The place depends
on what sets the number:

| What sets the number | Where the number goes |
| --- | --- |
| A constant alone | A row in the `## Limits` section of the service's README |
| A startup setting or a chart value, for a limit or timeout of `authz-agent` | The default where the setting is documented, and a row in the `## Limits` section that names the setting |
| A startup setting or a chart value, in every other case: an interval of `authz-agent`, or any number of another service | The default where the setting is documented, and no row |

- The README of a service is `components/<service>/README.md`. Add its `## Limits` section if it is missing.
- A startup setting is documented in the configuration section of that README. A chart value is documented in the
  chart's `values.yaml` and `values.schema.json`.
- An interval is a time between two actions of the service, such as the pause between two pulls or the lead time of a
  renewal. A timeout bounds how long one action or wait may take.
- If an ADR rule fixes the number, name the rule in an HTML comment in the row: `<!-- ADR-0095 R7 -->`.
- A constant of `authz-agent` that no client and no operator meets gets no row. Neither does the largest value that a
  setting accepts, which the error of the setting states, nor a limit of the call for the M2M token, which the README
  leaves out.

The `## Limits` section of `authz-agent` holds every limit and timeout that these rules ask for, and `go test .` at the
module root checks it. It may lack an interval, and the section of another service may lack any number: there, add rows
only for the numbers that the change touches.

For a row of `authz-agent`, name the constant and its value in the row, and end the doc comment of the constant with the
sentence `The Limits section of components/authz-agent/README.md lists this limit.` The test fails when a row and its
constant disagree on the value, and when only one of the row and the sentence is there.

The test also fails when a constant named `max…`, `Max…`, or `Default…Timeout` has neither the sentence nor an entry in
`notListed` of `limits_test.go`. It reads the constants of every service and package of the root module outside `test/`
and `tools/`. For a constant that gets no row in the README of `authz-agent`, one of another service included, add the
entry with the reason. The test does not report a missing row for a constant with another name, such as
`recordInterval`.

A change that touches only ADRs or other documents under `docs/` leaves code, chart files, and service READMEs
as they are.
