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
The schema, inline projection context and wire schema form the offline
definition-set pin. Regenerate the client schema using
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
store ID, dataset epoch and activation ID. It applies migration 3 atomically
and can retry the exact matching target. Opening Runtime automatically initializes
neither the addition nor any procedure. Legacy stores retain their existing
schema and Runtime v1 transport. An older executable that lacks migration 3
support cannot open an upgraded store for writing.

An explicit deployment composition supplies a `ProcedureApplication` to
`make_server(runtime, procedures=application)`. It must supply a qualified
Procedure authority verifier. The separate operation and resource scopes are
bound to each request digest, authenticated subject, exact store and namespace.
Existing Runtime v1 authority supplies no permission for this channel. A
production-native issuer/receiver descriptor set and reviewed deployment setup
remain required for live access. The standard Runtime CLI leaves the new channel
disabled.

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

## Publication and recovery

Publishing requires the exact current source ref, Runtime definition
precondition, draft revision and digest, compiled pin, and retained Frank
manifest artifact. An explicitly supplied manifest verifier must validate
the actual stored bytes against the selected source and compiled pin and
return the trusted manifest schema pin and supported executable steps. Runtime
checks that the manifest artifact input is declared and bound to every returned
step, including every step named by a source instruction. On run admission it
requires the precise manifest artifact retained by that publication.

The owner appends the immutable Runtime version, exact Procedure publication,
activation pointer, event and idempotent result in one transaction. Original,
rendered and JSON-LD file bytes are content-addressed values in that same private
SQLite database. No external staging directory can be omitted from a supported
database backup. Failed writes roll back their staged files with the rest of
the transaction. A lost response is recovered by replaying the same request ID
and content under current qualified authority. Historical Runtime v1 versions
and already-admitted runs retain their pins.

The Frank manifest verifier has an explicit seam in this owner implementation.
Its test fixture exercises the binding but supplies no live Frank manifest
contract, company reuse approval, or installed authority. An unreconciled
import, incompatible manifest or unconfigured verifier stays unpublished.
