# Acceptance Task Rules

High-risk acceptance uses the independent static review contract in [Acceptance Review Rules](acceptance-review-rules.md). Standard uses its proportional completion report.

## Independent Reviewer
In one static review, trace the promised user outcome through the delivery and its callers and dependencies. Look for failures the assertions could miss, compatibility regressions, partial state and unnecessary complexity. Explain the observable impact and cite the source evidence that confirms or rules out each failure.

## Primary Output
Write one `acceptance-report.md` in the active packet.

## Reviewer Context
Use `context.py --workflow-tier high-risk --stage acceptance --packet <packet>` for the initial context. Start with the request, approved proposal, risk profile, relevant rules and current source paths. After independently tracing behavior, inspect design rationale, tests and current run evidence under [Acceptance Review Rules](acceptance-review-rules.md). Use `--acceptance-parent` only for report integration. Keep previous conclusions, repair narratives and review records out of the starting inputs.

## Execution
1. Run `task-transition.py --task <packet>/task.yaml begin-review`. This verifies prior receipts and prints the `Review challenge`. Repeating this command after an interruption recovers the current challenge or binding without clearing findings.
2. Use [Reviewer Context](#reviewer-context), confirmed constraints, environment, packet location, review instructions and challenge. Read current primary sources. Form an independent judgment before consulting the authors' conclusions. Apply [Independent Review](task-execution-rules.md#independent-review) and the [static review rules](acceptance-review-rules.md). Return concrete findings, attempted counterexamples, removal checks and coverage limits to the parent. Never run tests, builds or runtime probes. For an explanatory refresh, follow [Independence And Review Order](acceptance-review-rules.md#independence-and-review-order).
3. Record the result once using the challenge. Supply a concrete source, failure scenario and observed outcome. Use `block` for unresolved defects or material gaps. Recording a review does not advance the stage.

   `task-transition.py --task <packet>/task.yaml review --challenge <value> --result <pass|block> --evidence "<specific check and outcome>"`

4. The parent integrates the findings into one report, checking issue outcomes, each `change_id`, all categories and document consistency. Even an eligible testing skip requires validation adequacy review. A block prevents acceptance. Follow [Decision And Routing](acceptance-review-rules.md#decision-and-routing) immediately for blocking findings, including explicit confirmation for any proposal correction. After return and repairs restart at step 1 on the corrected delivery.
5. For `accepted` only, copy the returned `Review binding` into the report. Parent runs `task-transition.py --task <packet>/task.yaml complete`, then `task-index.py remove --task <packet>/task.yaml`. See [Receipt Binding](schema-validation-rules.md#receipt-binding).
