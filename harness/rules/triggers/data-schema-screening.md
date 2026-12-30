# Data and Schema Risk Screening

Could existing records, files, serialized state or cache keys become unreadable, stale or lost? Check whether older readers and rollback still work.

For added or modified persistent data, follow [plan confirmation](../proposal-doc-rules.md#persistent-data-and-exported-interface-plan-confirmation) in every tier. Changes to existing data also require a [migration decision](../proposal-doc-rules.md#existing-persistent-data-migration-confirmation).
