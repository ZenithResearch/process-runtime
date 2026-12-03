# Changelog

## [Unreleased]

### Added
- Add explicit owner identity, reviewed SQLite migration/recovery, inactive snapshots and fresh empty descendants — prevents copied or restored databases from silently reusing active execution ownership.
- Add versioned authorized handoff retirement and complete run effect-settlement reads with a wire-only client — gives Service replacement a durable no-admission barrier and prevents terminal cancellation from hiding unresolved external effects.
- Add the proposed Runtime ontology module, pinned normalized Zenith Core and Messaging imports, complete application mappings and offline package inspection — gives consumers reviewed inheritance and reproducible shared vocabulary resolution.
- Clean public source baseline — make component implementation inspectable while preserving private history, live state and qualification evidence.

### Fixed
- Reconcile effect settlement with immutable intent/state history and retain completed identity-operation results — missing mutable effects, state regressions and lost activation acknowledgements cannot fabricate settlement or strand exact recovery.
- Check shared reuse against the emitted Runtime class inventory — catches redundant local Artifact, Inbox and Outbox classes.
