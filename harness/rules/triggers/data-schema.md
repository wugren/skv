# Data, Schema, And Migration Trigger

## Required Coverage
- Adding or modifying persistent data, including files and databases, requires explicit user confirmation of the proposed plan during proposal, in every tier, under [Persistent Data And Exported Interface Plan Confirmation](../proposal-doc-rules.md#persistent-data-and-exported-interface-plan-confirmation).
- Changes to existing persistent data require user confirmation of whether migration is needed during proposal, in every tier, under [Existing Persistent Data Migration Confirmation](../proposal-doc-rules.md#existing-persistent-data-migration-confirmation); do not defer that decision to design.
- Proposal or design states migration, rollback, reset, retention, and mixed-version expectations for persisted data, schemas, serialized state, cache keys, indexes, and defaults.
- Testing covers old data, new data, partial migration failure, rollback, and mixed-version or reset paths where relevant.

## Reviewer Focus
- Check irreversible writes, stale readers, downgrade behavior, backup/recovery impact, and data-loss risk.
