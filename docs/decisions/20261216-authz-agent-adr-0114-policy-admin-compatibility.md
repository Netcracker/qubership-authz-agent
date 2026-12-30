# Keep the contract of access-control 6.1.6 in authz-policy-admin, and depart from it only by a numbered ADR rule

## Status

Proposed

<!-- markdownlint-disable-next-line MD001 -->
#### Owner

kichasov

#### Participants and approvers

- The project architect (`mr-joom`) approves this record.
- The owner of the policy decision code (`vlsi`) proposed these compatibility principles.

#### Related ADRs

- [authz-agent-ADR-0090: Read the legacy configuration export through one strict reader](20261025-authz-agent-adr-0090-one-strict-reader-for-the-legacy-export.md)
- [authz-agent-ADR-0097: Answer as legacy access-control, and depart from it only to narrow access or by a recorded decision](20261107-authz-agent-adr-0097-departures-from-legacy.md)

## Context

authz-policy-admin replaces the administration and distribution API of access-control. Configuration tools, tenant
administrators, in-process evaluators, and `authz-agent` already rely on that API.

Releases of access-control differ: 6.1.6 stores a condition without the spaces around it, and an older release probably
stored it as written (ADR-0090). Some behavior of access-control is a defect: where a tenant has customized a policy
set, reading `GET /access/v3/config/policySets` probably moves policies from one tenant to another (ADR-0090).

## Decision

We will keep the observable contract of access-control 6.1.6 in authz-policy-admin, and depart from it only where a
numbered rule of an ADR names the departure.

### Terms

- **covered route**: a method and path that access-control 6.1.6 serves under `/access/`, `/template/`, or
  `/api/`, or `GET /api-version`, except the policy decision routes, whose paths contain `/check/`.
- **observable contract**: the HTTP status and the body that access-control 6.1.6, with its default settings, can return
  to each request in any sequence of requests to covered routes, and how long it holds a poll. Only the following is
  outside the contract:
  1. whitespace, the order of object keys, and the way a number of equal value is written;
  2. the order of policy sets, policies, rules, PIP declarations, and obligations, at any depth, and of the roles,
     permissions, and field names they list;
  3. the times and authors of changes;
  4. the value of a collection hash, but not which changes make a poll report a change;
  5. the value of an id that the service generates, but not whether an id stays the same from one request to the next,
     nor which element a reference names;
  6. a response that the HTTP server gives before it routes the request, such as to malformed HTTP framing;
  7. the response headers other than `Content-Type`;
  8. the text of an error that is written for a person. The HTTP status and the machine-readable error code stay in the
     contract;
  9. an error response that authz-policy-admin gives because a dependency of its own, such as its database, is
     unavailable.
- **departure** (of authz-policy-admin): any difference between authz-policy-admin and the observable contract, such as
  refusing a request that access-control 6.1.6 accepts, or not serving a covered route.
- **widens access**: a departure widens access when a caller gets or changes something that access-control 6.1.6
  refuses, or when, after the same requests, a policy decision point can allow a request that it would deny with
  access-control 6.1.6.

### Rules

- **R1** (`policy-admin`). authz-policy-admin keeps the observable contract, except for the departures that numbered
  rules of ADRs name as R2 states. Any other departure violates this rule, even when it only refuses more.
- **R2** (`policy-admin`). A numbered rule names a departure when it says that authz-policy-admin departs from
  access-control 6.1.6, what changes, and whether the departure widens access. Text outside a numbered rule names no
  departure.

### Justification

Callers rely on what access-control does today, its defects included, so a difference has to be a decision that a
reviewer can find (R1). A rule that only describes the new behavior does not show the reviewer that callers lose
something or that access grows, so the rule says so (R2).

One release as the reference gives every implementer and every test the same answer, and 6.1.6 is also the
reference of ADR-0097 (R1).

The order in which access-control 6.1.6 lists nested policies and rules is probably not stable, so the observable
contract leaves it out. The ids of simplified policies are different: deploying the same policies again keeps them, and
new ids on each deployment would make every client fetch the policy sets again (R1).

### Alternatives considered

- **A1. Return the same bytes as access-control 6.1.6.** Rejected by R1, which requires only the
  observable contract: whitespace, key order, and number spelling carry no meaning in JSON.
- **A2. Allow a departure that only refuses more without a rule, as ADR-0097 does for the removal of some defects.**
  Rejected by R1: a refused write can leave an older permissive rule active or keep a `DENY` rule from being stored, so
  refusing more can widen access.
- **A3. Take the release that each installation runs as the reference.** Rejected by R1: one behavior would
  conform in one installation and violate the rule in another.

## Consequences

Negative:

- A defect of access-control 6.1.6 stays in authz-policy-admin until a rule names its fix as a departure (R1).
- An installation that moves from another release of access-control can see differences that no rule names.
