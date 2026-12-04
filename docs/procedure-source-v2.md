# Procedure v2 channel

Procedure v2 adds owner display metadata, replacement originals, publication
discovery and exact result recovery. Persisted source and publication records,
JSON-LD and historical asset readback continue to use the exact [v1
contract](procedure-source-v1.md).

Install discovery storage explicitly against the reviewed store, epoch and
activation using `identity_cli procedure-discovery-install`. The v1 Runtime
routes keep working after this upgrade. The optional private Runtime
`--procedure-config` uses `runtime.procedure-configuration.v2` to select the
v2 channel against that storage. This selection requires the complete matching
native receiver catalog for both versions. `publication: null` keeps source
operations available without Frank and disables executable eligibility.

`GET /v2/procedures` returns the configured capabilities. The two request
routes are `POST /v2/procedures/commands` and `POST /v2/procedures/queries`.
They accept `procedure.transport.v2` carrying the closed v2 request and
base64 authority. Runtime verifies the canonical request digest and current
operation scope. A native v2 allow rule requires an `owner_runtime_store`
selector with `store_id`, `dataset_epoch` and `activation_id`, plus the exact
Procedure resource. Catalog uses `procedures/{namespace}/catalog` and every
other operation binds `procedures/{namespace}/sources/{procedure_id}`.

| Opcode | Operation suffix before `.v2` | Effect |
| --- | --- | --- |
| `0x90` | `procedure.source.create` | Append a native source with display metadata. |
| `0x91` | `procedure.source.import` | Append an unreconciled import with metadata and exact original attachments. |
| `0x92` | `procedure.source.revise` | Compare the exact source head and append a revision with selected metadata and originals. |
| `0x93` | `procedure.source.catalog` | Page source heads with recorded time and display metadata. |
| `0x94` | `procedure.publication.list` | Page the verified historical bindings for one exact source revision. |
| `0x95` | `procedure.publication.eligibility` | Verify one exact binding and report eligibility at the current owner observation. |
| `0x96` | `procedure.command.result.get` | Read the authenticated subject's original result without executing the command. |

The display title is trimmed printable text up to 120 characters. The
optional summary is up to 1,000 characters. Display metadata lives alongside
the exact source revision and does not alter normalized SOPContent. A legacy
untitled revision reports null metadata. Later v1 and v2 edits carry forward
the metadata unless a v2 edit explicitly supplies new metadata.

Revision can retain the existing originals or explicitly replace the set.
A replacement is a nonempty bounded list of uploaded originals and
carry-forward selectors that match the prior attachment name and complete
artifact reference. The revision preserves stable Procedure and SOP identity.
Existing originals and their authored provenance remain readable on their
previous revisions. Imports are unreconciled until separately reviewed through
the v1 reconciliation command. Upload and storage do not execute file content.

Publication discovery is historical and scoped to the exact source revision.
Eligibility separately requires the current exact source head and the
qualified owner startup selection for its manifest. It reports
`eligible`, `source_superseded`, `selection_unavailable` or
`selection_mismatch`. The returned observation time and selection digest
identify the check that was made, without asserting later cross-owner state.

Recovery accepts the exact original wire version, operation, command ID and
canonical digest. It returns a committed original response only under current
exact admission for the original subject, owner activation and Procedure
resource. A fresh authorized read can retrieve a committed response after the
original proof expires. Recovery does not resend an uncertain command or
execute an absent one. Its receiver allow rule binds the exact original native
operation and wire through `procedure_recovery_operation`. A restored store
requires current admission in its new epoch. The normal recovery endpoint does
not expose prior-activation results.

Regenerate the closed v2 schema with `python scripts/export_procedure_v2_contract.py`.
