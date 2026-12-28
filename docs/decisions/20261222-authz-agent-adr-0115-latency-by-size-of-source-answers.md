# Give a decision request 5 ms for answers of up to 50 entries, and more time for larger ones

## Status

Proposed

<!-- markdownlint-disable-next-line MD001 -->
#### Owner

vlsi

#### Participants and approvers

- The owner of the policy decision code (`vlsi`) set these targets on 2026-12-22 and approves this record.
- The Netcracker/qubership-authz-agent maintainers (kichasov).

#### Related ADRs

- [authz-agent-ADR-0097: Answer as legacy access-control, and depart from it only to narrow access or by a recorded decision](20261107-authz-agent-adr-0097-departures-from-legacy.md)
- [authz-agent-ADR-0098: Treat a value the agent could not read as unknown, and read each value once per request](20261107-authz-agent-adr-0098-unknown-values-and-source-calls.md)

## Context

Legacy access-control states no latency target for a check and no limit on the entries of a PIP answer.

The time grows with the entries. The review of PR #205 measured these times at commit `f62df832` with two CPUs:

| Request | Time |
| --- | --- |
| One check, GENERAL PIP of 120 UUIDs | 0.7 ms |
| One check, GENERAL PIP of 1200 UUIDs | 6 to 7.4 ms |
| One check, MAPPING PIP of 1200 permissions | 2.4 to 2.9 ms |
| One check, permission scope of 120 policies with one ID each | 1.2 to 1.4 ms |
| One check, permission scope of 1200 policies with one ID each | 12 to 15 ms |
| One check, permission scope of 1200 policies with nine IDs each | 41 to 43 ms |

The conditions of the legacy stress test, 1227 simplified policies, read at most two different attributes of the
subject each.

## Decision

We will set the latency target of a decision request by the number of entries its sources return, and set none for an
answer of more than 1200 entries, for an entry of more than nine values, or for a long list in the resource.

### Terms

- **Source**: as ADR-0098 defines it.
- **Entry**: one element of the list that a PIP or the entitlements service returns, one permission that the tenant's
  MAPPING tables grant to the subject, or one policy in the answer of the permission scope service. Where a PIP returns
  an object, each element of each list that no other list contains is an entry, so `{"ids": ["a", "b"]}` has two. An
  answer without a list is one entry.
- **Values of an entry**: the IDs that a policy of the permission scope service lists, or the strings, numbers,
  booleans, and `null`s that any other entry holds at every level of nesting.
- **Decision time**: the median, over repeated runs of a request in a process that uses at most two CPUs at a time, of
  the time from the moment the agent has read the request, its body included, to the moment it starts to write the
  answer, without the time in which the request only waits for the answers of sources.
- **Bulk request**: a request to `check/resource/bulk` or `check/resource/bulk/operations`. Every other decision request
  is a **single request**.
- **Regular request**: a request with at most 50 items, counted as ADR-0097 R12 counts them, where each condition reads
  at most two PIPs, each source gives at most 50 entries, no entry has more than nine values, and no resource holds a
  list of more than 50 elements. In a single request, a MAPPING PIP may give up to 1200 entries.
- **Large request**: a request with at most 50 items, where each source gives at most 1200 entries, no entry has more
  than nine values, and no resource holds a list of more than 50 elements, and that is not a regular request.

### Rules

- **R1** (`translate`, `handler`). The decision time of a regular request is at most 5 ms.
- **R2** (`translate`, `handler`). The decision time of a large request is at most 50 ms for a single request and at
  most 120 ms for a bulk request.
- **R3** (`translate`, `handler`). A request that is neither regular nor large has no latency target.
- **R4** (`translate`, `handler`). A miss of R2 does not block the merge of a change. A miss of R1 blocks the merge of a
  change that introduces it, or that makes the decision time of a request that already misses R1 longer. Both are found
  by runs of the change and of its merge base on one machine. The exception is a form of policy or request that a
  Negative of this record or `AGENTS.md` names as a known limit: its miss does not block.

### Justification

A policy author who reads a long list from a PIP can expect the check to take longer, and such lists are rare. Holding
every size to 5 ms would spend work on those cases and delay the release, so the owner decided on 2026-12-22 to raise
the target for them (R2). The 50 ms cover the slowest single check in the table of the Context, a permission scope of
1200 policies with nine IDs each.

The agent does not control how long a source takes to answer, so the target leaves that wait out. A benchmark on two
CPUs repeats a median without a load-test stand (R1, R2).

The targets follow the entries that sources return. The caller sends a list in the resource, and a condition that
compares it with a source answer reads both, so a request with a long one gets no target (R3) instead of a size class of
its own. A list counts as long above the 50 elements that a source may give in a regular request. The time grows with
the values of an entry too, and the largest entry in the table of the Context holds nine IDs, so the owner decided on
2026-12-28 that a request with a larger entry gets no target (R3).

The owner does not want to hold a merge, or to spend much work, on rare cases, and decided on 2026-12-28 that a change
does not answer for a miss that it did not cause (R4). A simple fix is still worth making at once.

These targets do not relax any limit on the size of an input. The limits of ADR-0098 R19 and ADR-0098 R20 still bound
the memory of an answer over 1200 entries, which has no latency target (R3).

### Alternatives considered

- **A1. Keep 5 ms for every request, bulk included, whatever the number of entries.** `AGENTS.md` set this budget
  before, without saying how many entries a source returns within it, and this record reverses it. Rejected by R2: a
  single check over 1200 entries of a GENERAL PIP or 1200 policies of a permission scope misses it.
- **A2. Refuse a source answer of more than 50 or 1200 entries.** Legacy decides such a request, and the
  refusal would deny access that legacy grants.

## Consequences

Negative:

- A check over a source answer of 1200 entries can take ten times as long as a regular one, and a bulk request 24 times.
- A request over more than 1200 entries, or over an entry of more than nine values, can take any time that the limits on
  its input allow (R3). A request that reads a permission scope of 50 policies with 100 IDs each is one.
- A bulk request whose `iterate` compares the permission scope with the resource of the item takes 16 ms for 50 items
  and 32 policies, over R1 (#421).
- A request with a list of more than 50 elements in a resource can take longer than R2 gives a large request (R3). A
  `check/resource/bulk/operations` request that compares a resource list of 1200 elements with a source answer of the
  same size, such as `resource.b IS SUBSET subject.g`, takes 146 ms for 50 operations.
