---
task_manifest: task.yaml
status: draft
---

# [Module Name] Testing

Risk profile: ./risk-profile.yaml

<!-- Follow testing-doc-rules.md#generation-execution-and-repair: generate and register all confirmed proposal tests before unified execution; run only those cases. Repair test defects in testing or production defects through implementation, then rerun the complete task selection. Do not add scenarios or alter confirmed expectations. -->

<!-- Optional analysis only. proposal.md Test Design owns confirmed cases/assertions; testplan.yaml coverage owns their execution bindings/gaps; levels owns commands and manual/disabled reasons; machine-written run artifacts own execution results. Do not repeat them here. Record only rationale, implementation of confirmed proposal tests, environment limits, or investigation needed for validation/acceptance. No required headings, indexes, checklists, or line limit. -->

<!-- Only when a versioned local exception permits missing testplan.yaml, put the single coverage record here as ## Coverage with columns:
id | change_ids | design_source | target | case_types | element_types | level | status | test | step_id | assertion | reason
Use quoted inline lists for change_ids/case_types/element_types. Record manual/disabled/gap/not-applicable rows and concrete reasons. Automated covered cases require a runnable testplan. Do not create a second coverage record when a plan exists. -->
