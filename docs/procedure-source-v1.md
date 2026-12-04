# Procedure source and publication

Runtime's optional Procedure owner retains reusable procedure source and binds
it to existing Runtime versions. Each source has a stable owner-issued IRI in
one namespace and immutable numbered revisions. A revision retains normalized
`SOPContent`, original file bytes for imports, instruction files and their
roles, a deterministic structured rendition, separate authenticated-submitter
and asserted-author evidence, optional asserted repository/revision/path for
each original, and a pinned JSON-LD projection. Source-only
changes advance the source revision even when the executable hash is unchanged.

The profile composes the exact normalized Request schema checked into
`src/process_runtime/ontology_resources/zenith-v0.1.0/schemas/request.schema.json`.
Its SHA-256 is `3bd7b3555ccab509353831ee332a085665abf0688ee25af43afc11a7ce879776`.
The released v1 schema, inline projection context and canonical wire schema
form the frozen offline definition-set pin
`f16deac0b0c072e5fea5b2dd1bd3eb85533fcecb261c4371cf2840ac237973e8`.
The Runtime verifies the exact resource bytes and canonical wire definition
before building either projection. Historical publication bindings select the
original profile through their v1 schema even though the binding has no profile
field. The checked-in wire schema remains byte-identical to the output of
`python scripts/export_procedure_contract.py`. Procedure validates user-defined
input and outcome schema syntax and excludes external schema references.

## Exact semantic links

| Procedure field | Projection |
| --- | --- |
| Stable procedure and immutable source version | The JSON-LD `@id` identifies the version. `dcterms:subject` identifies the stable procedure. |
| Revised retained source | `prov:wasRevisionOf` identifies the exact prior source version. |
| Imported originals | `dcterms:source` identifies the exact derived-from files. Runtime profile links retain any asserted original location as provenance. |
| Reviewed reconciliation evidence | `dcterms:references` identifies the exact supporting evidence file. |
| Input/output schemas, rules, actions and applicability | Typed inline JSON schemas, ordered RDF lists for rules/actions, and IRI links for applicability and operations. |
| Instruction assignments | Runtime-owned role, step, resource requirement and exact document-version links. |
| Publication binding | `dcterms:source` links to the exact published source version. Runtime profile links specify the executable version, exact manifest, trusted manifest schema and draft identity. |

Sources and bindings use `zn:Artifact`. The application profile introduces
operational links within the Runtime-owned vocabulary and leaves Zenith's
shared ontology unchanged. Source and binding files include exact version IRIs,
SHA-256, media type and byte length. Reads verify those fields against the
retained bytes and authoritative revision. Imports start unreconciled.
Reconciliation requires separate authority and exact reviewed coverage evidence
for the selected source head. Subsequent normative or instruction revisions
require reconciliation again.

## Optional owner setup and transport

An authorized local owner of an already identified SQLite store explicitly
calls `SQLiteStore.install_procedures(expected_store=...)` with the reviewed
store ID, dataset epoch and activation ID. The offline CLI accepts the same
exact reviewed tuple from a private JSON file:

```sh
python -m process_runtime.identity_cli --database /private/runtime.db \
  procedure-install --expected-store /private/expected-store.json
```

Installation applies the Procedure metadata migration 3 and the physical
file migration 4 in a single owner transaction. A previously installed
migration 3 can be upgraded explicitly. It retains the existing source and
publication references and exact command results. Repeating installation for the
same admitted target verifies its current directory. Legacy stores retain their
existing schema and Runtime v1 transport. Runtime versions predating the physical
file guard reject migration 4. Procedure writes require migration 4 and its
admitted directory.

A later discovery channel uses a separately reviewed owner extension of
physical storage. To install its compatible layout after reviewing the exact
owner target, run `identity_cli procedure-discovery-install` with the same
`--expected-store` file. Migration 5 verifies existing publication bindings
before indexing them. It adds an immutable companion for per-revision display
metadata and leaves retained v1 source, publication and result bytes intact.
The original v1 capabilities and routes use either physical layout. Earlier
Runtime servers reject layout 5.

An explicit deployment composition supplies a `ProcedureApplication` to
`make_server(runtime, procedures=application)`. It must supply a qualified
Procedure authority verifier. The separate operation and resource scopes are
bound to each request digest, authenticated subject, exact store and namespace.
Existing Runtime v1 authority supplies no permission for this channel. A
production-native issuer/receiver descriptor set and reviewed deployment setup
remain required for live access. The standard Runtime CLI leaves the channel
disabled unless explicitly configured.

- `GET /v1/procedures` advertises the explicitly configured capability and profile digest.
- `POST /v1/procedures/commands` accepts closed `procedure.command.v1`
  source create/import/revise/reconcile and separate publish operations.
- `POST /v1/procedures/queries` accepts closed `procedure.query.v1` reads
  for an exact source, its attached file, history, catalog, or exact publication.

POST uses `procedure.transport.v1` with the request and base64 authority
evidence. `ProcedureClient` validates closed envelopes, exact result association
and returned artifact bytes. History/catalog cursor tokens are scoped to their
viewer, namespace, store/activation, operation and visible revision. A server
restart or scope change requires starting a new page. Catalog reads are an
indexed projection of canonical source revisions.

## Native CLI composition

The optional Runtime flag `--procedure-config` requires
`--receiver-config` and `--identity-mode required`. It opens only an
existing, admitted owner dataset. The exact store, epoch and activation must
match, and physical Procedure storage must already be installed.

The owner-private configuration uses the closed
`runtime.procedure-configuration.v1` shape with `expected_store` and
`publication`. A `null` publication selection enables authorized source and
query commands while publication remains unavailable. This permits first source
import and reconciliation. A reviewed publication selection has these fields.

| Field | Required value |
| --- | --- |
| `source` | Procedure `namespace`, `procedure_id` and exact current `source_ref` |
| `frank` | Installed `version`, three `package_files` SHA-256 pins, `manifest_schema_sha256` and separately reviewed `manifest_sha256` |
| `adapters` | An explicit nonempty registry of rows with `adapter_id`, exact `worker` pin, `capabilities`, `roles` and exact `tools`, `skills`, `resources` and `reviews` pins |

Startup checks the selected source projection and every retained attachment
before enabling the reviewed publication selection.
Each adapter pin has `id`, `revision` and `sha256`. The package file keys are
`frank_executor/__init__.py`, `frank_executor/model.py` and
`frank_executor/procedure_manifest.py`. Startup checks the selected files
against the installed `frank-executor` distribution. It compiles those
captured source bytes in a private package and checks the resulting manifest
schema pin. The fixed verifier loads independently of installed bytecode
caches and modules already present under the normal Frank package name. Frank depends on
Runtime. Deployments explicitly install the qualified Frank wheel alongside
Runtime and pin the full artifacts in their package review.

Procedure capabilities v1 advertises the complete command and query catalog,
so startup requires all ten native opcode mappings and matching public
receiver descriptors. Subject permissions remain individually scoped.
The current released native receiver has no Procedure operation mappings.
CLI startup therefore rejects the optional channel before opening storage
until the coupled native issuer, verifier and receiver policy are qualified.

With the reviewed Frank wheel installed in a disposable environment, run
`PYTHONPATH=src:tests python -m unittest procedure_frank_wheel` to verify the
selected package pins and publish a synthetic Procedure through the real
manifest callback. The general Runtime test suite has no Frank wheel dependency.

## Publication and recovery

Publishing requires the exact current source ref, Runtime definition
precondition, draft revision and digest, compiled pin, and retained Frank
manifest artifact. An explicitly supplied manifest verifier must validate
the actual stored bytes against the selected source and compiled pin and
return the trusted manifest schema pin, supported executable steps and exact
manifest input name. A verifier returning only the schema pin and steps can
bind the artifact only when those steps share exactly one declared artifact
input. Runtime checks that every covered step consumes the exact input and
meets its retained instruction resource requirements. Run admission verifies
the publication's manifest file and the exact artifact input.

The owner appends the immutable Runtime version, exact Procedure publication,
activation pointer, event and idempotent result in one transaction. Original,
rendered, instruction, JSON-LD and executable manifest bytes are primary
content-addressed files in `<database>.procedure-objects-<dataset_epoch>`.
They are owner read-only, and SQLite indexes exact filenames, SHA-256 and
byte lengths. The directory is private, tied to the owner store and epoch,
and checked with physical file descriptors before accessing objects.

The owner stages bytes under an exclusive temporary filename and fsyncs the
file plus its inode-bound staging intent before linking the immutable name.
It verifies the file and fsyncs the directory before SQLite can commit the
pointer. Restart and failed transactions reconcile that exact staging intent
against the committed index. Uncommitted staged data is removed. Committed
files and files without that staging witness are preserved. A lost response
recovers by replaying the same request ID and content under current qualified
authority.

The SQLite backup retains an immutable recovery copy of the bytes. Normal
migration 4 reads require the physical file, and a hash mismatch fails closed.
After a reviewed owner restore or move, a local operator can materialize
missing exact files from the verified backup copy:

```sh
python -m process_runtime.identity_cli --database /private/runtime.db \
  procedure-files-restore --expected-store /private/current-store.json
```

Recovery verifies the current store, epoch, activation, index and backup bytes
and preserves any existing file that conflicts, requiring operator
reconciliation. A new restored epoch uses a separate physical directory and
leaves the previous epoch's objects intact. The current operation has no
general garbage collector for historical or unclaimed files.

The owner takes an explicit verifier for the Frank manifest. The tests use a
disposable verifier and exercise the binding independently of live publication
or company reuse approval. An unreconciled import, incompatible manifest or
unconfigured verifier stays unpublished.
