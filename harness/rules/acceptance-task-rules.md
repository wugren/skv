# Acceptance Task Rules

High-risk acceptance uses the independent static review contract in [Acceptance Review Rules](acceptance-review-rules.md). Standard uses its proportional completion report.

## Primary Output
The canonical acceptance output is the active packet’s acceptance-report.md.

## Execution
1. Parent runs `lifecycle-check.py --task <packet>/task.yaml --require-prior acceptance`. Missing receipts return to their owner; passing receipts establish eligibility, not correctness.
2. Dispatch a reviewer who did not implement/test under [High-Risk Stage Subtasks](task-execution-rules.md#high-risk-stage-subtasks).
3. Read current primary sources: supplied issue requirements, proposal/design, delivery and relevant callers/dependencies, test design/code, and existing run evidence. Apply the review rule's independence, category, evidence, and static-only contracts; no tests/builds/runtime probes in acceptance.
4. Except for the focused explanatory refresh follow-up, before accepting perform the fresh pass in [Independent Review](task-execution-rules.md#independent-review). Prefer a fresh independent reviewer for this pass when available. Supply the request, constraints and current sources without earlier verdicts. Otherwise the independent reviewer switches entry point and hypothesis. Reconcile findings into the same report.
5. Record severity-ordered findings, exact `change_id` requirement coverage, all defect categories, and applicable document consistency before choosing a conclusion. Check issue outcomes directly; internal document agreement cannot compensate for missing behavior. No designed tests still requires full review of validation adequacy, without skipped testing artifacts.
6. Return report/findings to parent. [Decision And Routing](acceptance-review-rules.md#decision-and-routing) owns results and returns; any proposal-document problem requires `rejected` and explicit user confirmation before correction/return. Other in-scope defects use their owning stage without new approval; all runtime verification happens outside acceptance.
7. Only for `accepted`, parent runs `task-transition.py --task <packet>/task.yaml complete`, then `task-index.py remove --task <packet>/task.yaml`. Closure is bookkeeping, not proof of defect-free behavior.
