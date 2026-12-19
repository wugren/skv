# Contract And Protocol Trigger

## Required Coverage
- Adding or modifying exported interfaces requires explicit user confirmation of the proposed plan during proposal, in every tier, under [Persistent Data And Exported Interface Plan Confirmation](../proposal-doc-rules.md#persistent-data-and-exported-interface-plan-confirmation).
- Design names every affected API, CLI, RPC, event, message, file format, extension point, exported function, or cross-module interface.
- Record compatibility as `new`, `backward-compatible`, `migration-required`, or `breaking`, with affected callers and a migration path where needed.
- Testing includes positive and negative contract checks plus a boundary-focused validation path.

## Reviewer Focus
- Check error semantics, idempotency, undocumented caller dependencies, versioning, migration closure, and cross-module traceability.
