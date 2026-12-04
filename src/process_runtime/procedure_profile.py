"""Offline procedure consuming profile and immutable document projections."""
from importlib.resources import files
import json

from .domain import DomainError, Snapshot, sha256
from process_runtime_client.procedure_contract import SCHEMA, WIRE_SCHEMA_BYTES, validate_wire


RESOURCES = files("process_runtime").joinpath("ontology_resources")
PINNED_SOP_SHA256 = "3bd7b3555ccab509353831ee332a085665abf0688ee25af43afc11a7ce879776"
PINNED_WIRE_FILE_SHA256 = "502dcbd016cce785df3e86cc5e341fd11319d1414ad37c44b0a61abaccc398f9"
PINNED_WIRE_SCHEMA_SHA256 = "2142771a47571a7268d7ce6592e660cf8f149b506fc288b9beabbaf0b8a8ae25"
PINNED_PROFILE_SHA256 = "613a4566df52260935845518e26d75d5c711b49b0b4c763c171ffdb56a1df09a"
PINNED_DEFINITION_SET_SHA256 = "f16deac0b0c072e5fea5b2dd1bd3eb85533fcecb261c4371cf2840ac237973e8"
JSONLD = "application/ld+json"
REVIEW = "text/plain"
MANIFEST = "application/vnd.zenith.frank-execution-manifest+json"


def profile():
    """Resolve the released v1 definition set for both historical projections."""
    request_bytes = RESOURCES.joinpath("zenith-v0.1.0", "schemas", "request.schema.json").read_bytes()
    profile_bytes = RESOURCES.joinpath("procedure-profile-v1.jsonld").read_bytes()
    if sha256(WIRE_SCHEMA_BYTES) != PINNED_WIRE_FILE_SHA256:
        raise DomainError("storage_unavailable", "The Procedure v1 wire schema file differs from its release")
    wire_schema_sha256 = Snapshot.of(SCHEMA).digest
    if wire_schema_sha256 != PINNED_WIRE_SCHEMA_SHA256 or sha256(profile_bytes) != PINNED_PROFILE_SHA256:
        raise DomainError("storage_unavailable", "The Procedure v1 wire schema or projection profile differs from its release")
    if sha256(request_bytes) != PINNED_SOP_SHA256:
        raise DomainError("storage_unavailable", "The Procedure v1 normalized Request schema differs from its release")

    request = json.loads(request_bytes)
    if request["$defs"]["SOPContent"] != SCHEMA["$defs"]["sop"]:
        raise DomainError("storage_unavailable", "The Procedure SOPContent definition is not the exact pinned closure")
    projection = json.loads(profile_bytes)
    schema_ref = {"id": request["$id"] + "#/$defs/SOPContent", "sha256": PINNED_SOP_SHA256}
    definition_set = Snapshot.of({"profile_sha256": PINNED_PROFILE_SHA256, "wire_schema_sha256": wire_schema_sha256,
                                  "schema": schema_ref}).digest
    if definition_set != PINNED_DEFINITION_SET_SHA256:
        raise DomainError("storage_unavailable", "The Procedure v1 definition set differs from its release")
    return schema_ref, {"id": projection["@id"], "sha256": definition_set}, projection["@context"]


def stable_iri(store, namespace, procedure_id):
    return f"urn:zenith:runtime:procedure:{store['store_id']}:{namespace}:{procedure_id}"


def version_iri(store, source):
    return f"{stable_iri(store, source['namespace'], source['procedure_id'])}:v{source['source_version']}"


def iri(value):
    return {"@id": value}


def artifact(value, *, identity, revision, media_type):
    return {"id": identity, "revisionId": revision, "mediaType": media_type, "sha256": sha256(value),
            "byteLength": len(value)}


def source_projection(store, source):
    schema_ref, definitions, context = profile()
    validate_wire(source, "source")
    if source["content_schema_ref"] != schema_ref or source["definition_set_ref"] != definitions:
        raise DomainError("storage_unavailable", "Procedure schema and definition pins differ")
    stable = stable_iri(store, source["namespace"], source["procedure_id"])
    previous = source["previous_source_ref"]
    semantic = source["semantic_content"]
    provenance = source["provenance"]
    resource = {
        "@context": context, "@id": version_iri(store, source), "@type": ["zn:Artifact"],
        "dcterms:subject": iri(stable), "pr:semanticContent": iri(semantic["id"]),
        "pr:sourceVersion": source["source_version"], "pr:normativeVersion": semantic["version"],
        "pr:sourceMode": source["source_mode"], "pr:applicability": [iri(value) for value in semantic["applicability"]],
        "pr:inputSchema": {"@value": semantic["inputSchema"], "@type": "@json"},
        "pr:rules": {"@list": semantic["rules"]},
        "pr:actions": {"@list": [{"pr:operation": iri(action["operation"]), "pr:meaning": action["meaning"]} for action in semantic["actions"]]},
        "pr:outcomes": {"@value": semantic["outcomes"], "@type": "@json"},
        "pr:schemaDialect": iri(semantic["schemaDialect"]),
        "pr:renderedDocument": iri(source["rendered_document_ref"]["revisionId"]),
        "pr:instruction": [{"pr:role": binding["role"], "pr:step": binding["step_ids"],
                            "pr:resourceRequirement": binding["resource_requirements"],
                            "pr:document": iri(binding["artifact"]["revisionId"])} for binding in source["instruction_refs"]],
        "dcterms:conformsTo": [iri(schema_ref["id"]), iri(definitions["id"])],
        "pr:contentSchemaSha256": schema_ref["sha256"], "pr:definitionSetSha256": definitions["sha256"],
        "pr:authenticatedSubmitter": provenance["authenticated_submitter"], "pr:recordedAtMs": provenance["recorded_at_ms"],
        "pr:reconciliation": provenance["reconciliation"]["state"],
    }
    if previous is not None:
        resource["prov:wasRevisionOf"] = iri(previous["revisionId"])
    if source["imported_document_refs"]:
        resource["dcterms:source"] = [iri(entry["artifact"]["revisionId"]) for entry in source["imported_document_refs"]]
    imported_locations = [
        {"pr:document": iri(entry["artifact"]["revisionId"]), "pr:repository": iri(entry["origin"]["repository"]),
         "pr:sourceRevision": entry["origin"]["revision"], "pr:sourcePath": entry["origin"]["path"]}
        for entry in source["imported_document_refs"] if entry["origin"] is not None
    ]
    if imported_locations:
        resource["pr:assertedOriginalLocation"] = imported_locations
    if provenance["asserted_original_author"] is not None:
        resource["pr:assertedOriginalAuthor"] = iri(provenance["asserted_original_author"])
    if provenance["reconciliation"]["evidence_ref"] is not None:
        resource["dcterms:references"] = iri(provenance["reconciliation"]["evidence_ref"]["revisionId"])
    raw = Snapshot.of(resource).text.encode()
    return artifact(raw, identity=stable, revision=resource["@id"], media_type=JSONLD), raw


def render_source(content):
    # Canonical normative JSON is embedded in the owner rendition, preserving
    # structured schemas and literals without attempting to interpret the rules.
    return json.dumps(content, indent=2, ensure_ascii=False, sort_keys=True).encode() + b"\n"


def publication_projection(store, binding):
    # The v1 binding has no profile field. Its schema fixes the release context.
    _, _, context = profile()
    validate_wire(binding, "publication")
    source_ref, pin = binding["source_ref"], binding["pin"]
    version = f"urn:zenith:runtime:version:{store['store_id']}:{pin['process_version']}"
    manifest = binding["manifest"]
    resource = {
        "@context": context, "@id": f"{version}:procedure-binding", "@type": ["zn:Artifact"],
        "dcterms:subject": iri(source_ref["id"]), "dcterms:source": iri(source_ref["revisionId"]),
        "pr:processVersion": iri(version),
        "pr:executionManifest": iri(f"urn:zenith:runtime:artifact:{store['store_id']}:{manifest['content_hash']}"),
        "pr:manifestSchema": iri(binding["manifest_schema_ref"]["id"]),
        "pr:manifestSchemaSha256": binding["manifest_schema_ref"]["sha256"],
        "pr:draftRevision": binding["draft_revision"], "pr:draftSha256": binding["draft_sha256"],
        "pr:compilationHash": pin["compilation_hash"], "pr:manifestSha256": manifest["content_hash"],
        "pr:manifestInput": binding["manifest_input"], "pr:authenticatedSubmitter": binding["published_by"],
        "pr:recordedAtMs": binding["published_at_ms"],
    }
    raw = Snapshot.of(resource).text.encode()
    return artifact(raw, identity=resource["@id"], revision=resource["@id"] + ":v1", media_type=JSONLD), raw
