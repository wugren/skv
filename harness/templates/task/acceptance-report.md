# [Module Name] Acceptance Report

## Findings
| ID | Severity | Owning Stage | Correctness Category | Evidence | Problem | Blocking |
|----|----------|--------------|----------------------|----------|---------|----------|
| F-000 | none | none | overall | concrete primary sources inspected | no finding | no |

## Object and Scope
- Task manifest: task.yaml
- Review binding: <copy the binding from the passing review for accepted delivery>
- In-scope implementation:

<!-- Acceptance uses static analysis only: inspect current sources and existing run
artifacts; never execute tests, builds, application/services, or runtime probes.
In evidence rows distinguish static observations from prior execution evidence.
Any proposal-document problem requires rejected and explicit user confirmation.
Otherwise use needs changes and return implementation defects to implementation,
including delivered test code when test_only is true. Return execution defects and ordinary test defects to testing without another confirmation. -->

## Requirement Coverage
<!-- Follow harness/rules/task-execution-rules.md#independent-review. Record distinct concrete evidence for Counterexample and Removal Check in the same review of each change. -->
| change_id | Requirement or Boundary | Source | Implementation Evidence | Counterexample | Removal Check | Finding | Status |
|-----------|-------------------------|--------|-------------------------|----------------|---------------|---------|--------|
| CHG-example | required behavior or boundary | `proposal.md` section or item | concrete production path/symbol/runtime evidence | <failure scenario and source that rules it out or exposes it> | <what breaks if simplified or why no edit is needed> | <finding or outcome> | pass / fail |

## Independent Defect Discovery
| Category | Applicable Scope | Evidence Inspected | Adversarial Check | Finding or Not-Applicable Reason | Status |
|----------|------------------|--------------------|-------------------|----------------------------------|--------|
| requirement-and-behavior | requested behavior, boundaries, and necessity of new and changed behavior | concrete proposal rows and implementation paths | search for ambiguity, missing/unintended behavior, counterexamples, and unnecessary structural changes, abstractions, refactoring, or unrelated edits | concrete finding or no defect found | pass / fail |
| logic-and-control-flow | changed and behavior-critical control paths | concrete symbols/call paths | challenge conditions, algorithms, branches, assumptions, and termination | concrete finding or no defect found | pass / fail / not-applicable |
| boundary-and-input | externally supplied or derived inputs | concrete validation/parsing paths | exercise malformed, empty, extreme, encoded, and trust-boundary cases | concrete finding or task-specific not-applicable reason | pass / fail / not-applicable |
| state-and-data-integrity | affected state and persistence | concrete owners/transitions/transactions | challenge illegal, partial, duplicate, stale, retry, and idempotency states | concrete finding or task-specific not-applicable reason | pass / fail / not-applicable |
| error-handling-and-recovery | fallible calls and failure paths | concrete error/timeout/cancellation paths | challenge propagation, rollback, fallback, partial failure, and recovery | concrete finding or task-specific not-applicable reason | pass / fail / not-applicable |
| resource-lifetime-and-cleanup | acquired resources and async work | concrete acquire/release paths | inspect cleanup on success, failure, timeout, and cancellation | concrete finding or task-specific not-applicable reason | pass / fail / not-applicable |
| concurrency-and-ordering | shared state and concurrent execution | concrete synchronization/order paths | challenge races, deadlocks, visibility, ordering, starvation, and cancellation | concrete finding or task-specific not-applicable reason | pass / fail / not-applicable |
| interface-and-compatibility | exported and consumed behavior | concrete interfaces/callers/contracts | challenge consumer assumptions, migrations, encodings, and semantic compatibility | concrete finding or task-specific not-applicable reason | pass / fail / not-applicable |
| security-and-capacity | trust and resource boundaries | concrete authorization/input/allocation paths | challenge bypass, injection, exposure, traversal, amplification, and unbounded work | concrete finding or task-specific not-applicable reason | pass / fail / not-applicable |
| test-adequacy | tests and observable evidence | concrete test cases/assertions/results | determine whether applicable failures can escape the current tests | concrete gap/finding or no adequacy defect found | pass / fail |

## Document Consistency
| Document | Source | Implementation Consistency | Finding | Status |
|----------|--------|----------------------------|---------|--------|
| design | `design.md`; use `not-present` when absent | implementation follows the documented solution shape | no mismatch | pass / fail / not-present |
| testing | `testing.md` and/or `testplan.yaml`; use `not-present` when absent | implemented behavior and tests do not contradict the testing document | no mismatch | pass / fail / not-present |

<!-- After refresh-documentation, insert ## Documentation Refresh Review before Conclusion.
Use columns: review_id | document | evidence | status. For every entry in the
design/testing receipt's documentation_reviews in lifecycle.json, copy its exact
id and repository-relative path, record concrete independent acceptance evidence,
and use pass before accepting. Keep rows for earlier amendments. Omit when unused. -->

## Conclusion
- Accepted / rejected / needs changes: accepted / rejected / needs changes
- Reason: explain why the completed defect search does or does not support acceptance
- Next action: close task or name the responsible stage and finding IDs
