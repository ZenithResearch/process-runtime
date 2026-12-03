# Runtime owner foundation

This slice adds store identity and the two Runtime barriers needed by a future
Service replacement protocol. It does not enable replacement, provision an
execution adapter, change a permission, execute a plan, or activate a live store.
The closed `runtime.*.v1` schemas, resources, generated client and schema-1
migration checksum remain unchanged.

## Store identity and explicit migration

`SQLiteStore(path, identity_mode="required")` creates an identity only for a new
database. An existing unidentified database is refused until offline
administration plans and applies its transition. The default `legacy` mode keeps
existing schema-1 deployments compatible; it cannot bypass the activation guard
once a dataset has owner metadata.

Schema 2 retains the exact schema-1 migration journal and adds append-only
`owner_metadata` revisions, immutable identity-operation results, immutable
`handoff_retirement` rows and an indexed immutable run-event reader. Public owner
identity is `store_id`, `dataset_epoch`, and `activation_id`, each a UUID. The
semantic namespace is separate: `urn:zenith:runtime-store:<store_id>:`. File paths
are private activation bindings, never semantic identity.

An owner-private `.activation.json` binds the exact metadata digest, absolute
database path, device and inode. The open database descriptor remains pinned.
Every Runtime transaction checks the connection's metadata and the physical
binding before reading/writing and again before committing. An application handle
pins its complete startup metadata; a later valid restore/promotion cannot be
silently adopted by an old process. It must restart and explicitly rebind. Direct reads,
readiness and integrity checks also enforce the binding. Identified transactions
require the exact supported schema version 2 on admission, each port operation
and pre-commit, so an old process cannot continue after a future storage upgrade. A pending identity
journal, missing/mismatched metadata, replaced database, copied sidecar, unsafe
permissions, hard links or symlinks fail closed. Private JSON is read through a
bounded no-follow descriptor with fstat and named-inode checks, not a
check-then-read pathname sequence.

Stop the selected Runtime before identity administration. The same exclusive
writer lock is acquired; an offline administration handle cannot serve Runtime
commands or queries. Take a consistent backup of the database, WAL if applicable,
and owner-private activation material before changing identity. Example commands
use a disposable path and do not run automatically:

```sh
python -m process_runtime.identity_cli --database /private/runtime/runtime.db plan --operation initialize --output /private/runtime/review.json
python -m process_runtime.identity_cli --database /private/runtime/runtime.db apply --plan /private/runtime/review.json
python -m process_runtime --database /private/runtime/runtime.db --identity-mode required
```

A plan binds the reviewed logical database fingerprint (including WAL-resident
records), physical database, old metadata and exact new identities. Apply rejects
changed content or a different file. A private journal is fsynced before the
SQLite commit; activation is fsynced afterward. A crash at either boundary blocks
normal startup and requires `identity_cli ... recover`, which recovers the exact
retained identities. Recovery does not allocate another store or epoch. The exact
reviewed plan and result are retained in the same SQLite commit as metadata, so a
completed apply retry and a crash after activation but before the acknowledgement
also recover the original result without another identity revision.

Supported lifecycle operations:

- `initialize`: assign identity to an explicitly reviewed legacy dataset without
  rewriting runs, results, outboxes or receipts.
- `move`: preserve store, epoch, namespace and history; rotate the private
  activation. Move the database and matching activation together while stopped.
  The previous database location must be absent when paths differ.
- `restore`: preserve store and namespace but allocate a new dataset epoch and
  activation. Restore matching database and private activation material while
  stopped, then review and apply this transition before launching. A restored
  snapshot cannot reuse a previously accepted epoch as fresh evidence.
- `clone --destination <new-db>`: create a consistent read-only inactive snapshot.
  No private activation is copied or generated. Changing its file permissions
  cannot turn it into an admitted writer.
- `descendant --destination <new-db>`: allocate a fresh EMPTY store, epoch,
  activation and namespace. Persist source store/epoch/snapshot ancestry in an
  immutable owner table in the same metadata initialization commit. Copy no
  process definitions, versions, artifacts, runs, Steps, Attempts, actors,
  leases, handoffs, retirement receipts, results, replay admissions, events,
  outboxes, receiver credentials or grants. Mutable aggregate/library import
  is outside this first slice.

A filesystem copy remains backup/archive evidence, not a second admitted live
owner. There is no automatic writable clone of active execution records. Old
binaries reject schema 2; rollback disables new owner features while retaining
this compatible reader and all committed records. Do not restore an old backup
over later execution or retirement evidence as a feature rollback.

## Versioned, authorized owner channels

The existing bounded `runtime.transport.v1` framing carries requests on separate
`POST /v1/store/queries` identity route and separate
`POST /owner/v1/queries` / `POST /owner/v1/commands` Runtime foundation routes. They use the same
receiver-owned verifier, fresh revocation/permission policy, exact request digest,
finite authority window, replay admission and transaction as v1. No unverified
caller actor or completion field is accepted. The deny-all default remains.

`owner.store-query.v1` is closed:

```json
{"schema":"owner.store-query.v1","request_id":"describe-1","operation":"store.describe","expected_store":null}
```

`expected_store` may instead name exactly `{store_id,dataset_epoch}`. The closed
`owner.store-info.v1` result contains `schema`, `request_id`,
`service="process-runtime"`, `store_id`, `dataset_epoch`, `activation_id` and
`capabilities`. Current capabilities are `handoff.retire` and
`run.effect-settlement`. This public response omits private file paths and global
record revisions. It establishes identity, not execution authority.

| Operation | Native descriptor | Opcode | Exact resource |
| --- | --- | --- | --- |
| store.describe | runtime.store.describe.v1 | 0x6A | store |
| handoff.retire | runtime.handoff.retire.v1 | 0x52 | handoffs/SHA256(canonical {source,event_id}) |
| handoff.inspect | runtime.handoff.inspect.v1 | 0x6C | handoffs/SHA256(canonical {source,event_id}) |
| handoff.consume | runtime.handoff.consume.v1 | 0x4D | handoffs/SHA256(canonical {source,event_id}) |
| run.cancel | runtime.run.cancel.v1 | 0x43 | runs/{run_id} |
| run.effect-settlement | runtime.run.effect-settlement.v1 | 0x6B | runs/{run_id}/effect-settlement |

These descriptors must be separately supported and qualified by an installed
production authority adapter. Adding these code paths does not add a manifest
entry or grant. Unknown/unqualified production authority stays denied.

Portable closed schemas ship separately as `owner-runtime-v1.schema.json` in
`contracts/` and the wire-only client package. `OwnerRuntimeClient` provides
`describe_store`, `retire_handoff` and `effect_settlement`, validating exact
request/result IDs, owner identity and closed shapes. It never imports Runtime
persistence code and never rebases an uncertain request.

## Dataset-bound admission and cancellation

The same separate closed owner command channel also supports `handoff.consume`
with the exact original `service.runtime-handoff.v1` event as payload, and
`run.cancel` with `{run_id,expected_run_version,reason}`. Both require the expected
store/epoch in the signed envelope and validate it inside the same writer
transaction as mutation. An equal run or process ID in a substituted dataset
cannot receive either operation after a stale preflight identity read.

These operations delegate the existing admission/cancellation engine and retain
its run IDs, immutable inbox, expected-version checks, cancellation semantics and
postcommit wakeup hints. Native authority uses the existing business operation
names/opcodes while signing the distinct owner envelope's complete exact bytes.
No descriptor/grant is added by installing this wrapper. Results are separately
closed owner envelopes with the receiving store/epoch/activation and the exact
run/version/pin. Exact owner retries recover the original result after restart.
Legacy v1 commands, results and retained outboxes are never rewritten into owner
commands. A new command ID cannot rebase a stale cancellation or bypass a retired
handoff.

## Atomic handoff retirement

`owner.runtime-command.v1` requires exactly `schema`, `request_id`,
`operation="handoff.retire"`, `expected_store={store_id,dataset_epoch}` and
`payload={source,event_id,payload_digest}`. The digest is SHA-256 of the complete
canonical original `service.runtime-handoff.v1` payload, not a partial summary.

Retirement and existing `handoff.consume` arbitrate under one Runtime writer
transaction. If consume committed first, retirement returns
`disposition="admitted"`, the original run, its exact pin and current version.
It creates no no-run receipt. If retirement commits first, it stores an immutable
tombstone and returns `disposition="retired"`, its stable `retirement_id`,
observation time and verified subject. Later v1 consume rejects with the existing
`not_ready` error; changed bytes under that source/event reject with
`idempotency_conflict`. A verified exact subject/request retry returns its
original committed result with `duplicate=true`, including across restart.

No v1 result/event schema grows a retirement field. The owner result is a separate
`owner.runtime-result.v1`; the tombstone and exact request result share a commit.
A Service consumer must retain the verified owner receipt before treating a
handoff as permanently unadmitted. An absent run query is never sufficient.

## Exact handoff observation

`owner.runtime-query.v1` operation `handoff.inspect` requires the expected
store/epoch and exact `{source,event_id,payload_digest}`. The read verifies the
immutable admitted event's complete digest, canonical run ID, original pin and
source binding before returning `disposition="admitted"`, current run version and
pin. This is a fresh owner observation, separate from any original v1 receipt.
Neither receipt bytes nor old event/command IDs are rewritten.

An absent or retired handoff returns only `disposition="not_admitted"` and the
queried identity/content/store binding. No tombstone or retirement receipt is
created or returned; absence never blocks a later consume and cannot satisfy a
replacement's retire-unadmitted barrier. Changed content under an already bound
source/event conflicts. Unknown outcomes require this exact owner read or the
explicit retirement operation, never a guessed run ID or proof of absence.

The operation is separately authorized under the receiver-local reserved 0x6C
mapping. Missing production descriptor/permission is denied, not inferred from
network access or another operation's grant.

## Whole-run effect settlement

`owner.runtime-query.v1` requires `operation="run.effect-settlement"`, exact
`expected_store`, and `payload={run_id,expected_run_version}`. It authorizes a
whole-run resource, not an individually permission-filtered subset. The result
includes the exact run state/version/pin, all pinned Steps and their current
fences, every historical Attempt (including superseded Attempts), every effect,
terminal receipt IDs/digests, record digests, and a consistent
`cursor==high_watermark` from the same transaction.

The owner validates complete step/Attempt ordinals, current fences, terminal
receipt binding and effect-to-Attempt/run/fence binding before returning
`complete=true`. Mutable effect rows must also match the complete expected effect
inventory and latest state reconstructed from immutable intent/dispatch/observe/
resolve events, including the unknown-state transitions from cancellation and
lease expiry. A missing effect row or a hash-valid state regression rejects the
read. The response includes `effect_inventory_digest` for that reconciled set. Stale versions, missing history, inconsistent records and
oversized complete results fail rather than returning a partial proof.

`settled=true` additionally requires a terminal run, no active Attempt, and every
effect in `intent` (never dispatched), `succeeded` or `failed`. Dispatched,
acknowledged, unknown and unsupported outcomes block settlement. In particular,
cancelling a run does not prove that a remote Matrix/provider effect stopped.
Only the existing separately authorized observation/reconciliation paths may
resolve that outcome. The result enumerates blockers without redacting them into
an apparent success. Callers cannot submit `complete`, counts or settlement
claims; nor may they supply a pagination limit for this proof.

## Disposable validation

`tests/test_owner_foundation.py` exercises migration and crash recovery, copied
store rejection, private descriptor races, move/restore/clone ownership,
transaction-time binding loss and rollback, v1 conformance on schema 2,
consume/retire both orders and concurrency, changed-byte conflicts, lost HTTP
acknowledgements, exact restart recovery, whole-run reads across storage pages,
missing historical Attempts and cancelled runs with unresolved external effects.
The HTTP tests use a separate wire-only consumer and the shipped explicit local
development verifier. These tests do not claim native production adapter
qualification or live Service replacement acceptance.
