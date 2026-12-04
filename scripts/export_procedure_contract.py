"""Generate the optional Procedure wire closure from Runtime and pinned Zenith definitions."""
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CLIENT = ROOT / "src/process_runtime_client"
PIN = ROOT / "src/process_runtime/ontology_resources/zenith-v0.1.0/schemas/request.schema.json"
DIALECT = "https://json-schema.org/draft/2020-12/schema"


def ref(name):
    return {"$ref": "#/$defs/" + name}


def literal(value):
    return {"const": value}


def enum(*values):
    return {"enum": list(values)}


def obj(**fields):
    return {"type": "object", "properties": fields, "required": list(fields), "additionalProperties": False}


def with_optional(schema, **fields):
    return {**schema, "properties": {**schema["properties"], **fields}}


def array(item, maximum):
    return {"type": "array", "items": item, "maxItems": maximum}


def string(pattern=None, *, maximum=512):
    if pattern is not None and pattern.endswith("$"):
        pattern = pattern[:-1] + r"(?![\s\S])"
    return {"type": "string", "minLength": 1, "maxLength": maximum, **({"pattern": pattern} if pattern else {})}


def integer(minimum=1, maximum=2**53 - 1):
    return {"type": "integer", "minimum": minimum, "maximum": maximum}


def optional(schema):
    return {"anyOf": [schema, {"type": "null"}]}


def operation(schema, operation_name, payload, **fields):
    return obj(schema=literal(schema), operation=literal(operation_name), request_id=ref("id"),
               expected_store=ref("store"), namespace=ref("key"), payload=payload, **fields)


def response(schema, **operations):
    return {"oneOf": [obj(schema=literal(schema), request_id=ref("id"), operation=literal(name), **fields)
                      for name, fields in operations.items()]}


def contract():
    key = string("^[a-z][a-z0-9._-]{0,63}$", maximum=64)
    identifier = string("^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$", maximum=128)
    digest = string("^[a-f0-9]{64}$", maximum=64)
    uri = {**string("^[A-Za-z][A-Za-z0-9+.-]*:", maximum=384), "format": "uri"}
    uuid = {**string(maximum=36), "format": "uuid"}
    media_type = string("^[a-zA-Z0-9.+-]+/[a-zA-Z0-9.+-]+$", maximum=128)
    pin = obj(process_id=identifier, process_version=identifier, compilation_hash=digest)
    runtime_artifact = obj(content_hash=digest, media_type=media_type, byte_length=integer(0, 1048576))
    artifact_fields = dict(id=uri, revisionId=uri, sha256=digest, byteLength=integer(0, 2097152))
    artifact = obj(**artifact_fields, mediaType=media_type)
    source_ref = obj(**artifact_fields, mediaType=literal("application/ld+json"))
    upload = dict(name=key, media_type=media_type, content_base64={"type": "string", "maxLength": 1398104})
    original_origin = obj(repository=uri, revision=identifier, path=string(maximum=512))
    instruction = dict(name=key, role=key, step_ids=array(identifier, 64),
                       resource_requirements=array(string(maximum=256), 64))
    page = dict(cursor=optional(string("^[A-Za-z0-9_-]+$", maximum=2048)), limit=integer(1, 25))
    author = dict(procedure_id=key, semantic_content=ref("sop"),
                  instructions=array(obj(**upload, **{k: v for k, v in instruction.items() if k != "name"}), 64))
    commands = {
        "procedure.source.create": obj(**author),
        "procedure.source.import": obj(**author, originals={**array(with_optional(obj(**upload), origin=ref("original_origin")), 64), "minItems": 1},
                                       asserted_original_author=optional(uri)),
        "procedure.source.revise": obj(**author, source_ref=ref("source_ref")),
        "procedure.source.reconcile": obj(procedure_id=key, source_ref=ref("source_ref"),
                                          coverage=string(maximum=8192)),
        "procedure.publish": obj(procedure_id=key, source_ref=ref("source_ref"), pin=ref("pin"),
                                 expected_process_version=integer(), draft_revision=integer(), draft_sha256=digest,
                                 manifest=ref("runtime_artifact"), manifest_input=identifier),
    }
    queries = {
        "procedure.source.get": obj(procedure_id=key, source_ref=ref("source_ref")),
        "procedure.file.get": obj(procedure_id=key, source_ref=ref("source_ref"), artifact=ref("artifact")),
        "procedure.source.history": obj(procedure_id=key, **page),
        "procedure.source.catalog": obj(**page),
        "procedure.publication.get": obj(procedure_id=key, source_ref=ref("source_ref"), pin=ref("pin")),
    }
    content = json.loads(PIN.read_bytes())["$defs"]["SOPContent"]
    source = obj(schema=literal("procedure.source.v1"), namespace=key, procedure_id=key,
                 source_version=integer(), previous_source_ref=optional(ref("source_ref")), semantic_content=ref("sop"),
                 source_mode=enum("native", "imported"),
                 imported_document_refs=array(obj(name=key, artifact=ref("artifact"), origin=optional(ref("original_origin"))), 64),
                 rendered_document_ref=ref("artifact"), instruction_refs=array(obj(**instruction, artifact=ref("artifact")), 64),
                 content_schema_ref=obj(id=uri, sha256=digest), definition_set_ref=obj(id=uri, sha256=digest),
                 provenance=obj(authenticated_submitter=identifier, asserted_original_author=optional(uri), recorded_at_ms=integer(),
                                reconciliation=obj(state=enum("native", "unreconciled", "reconciled"), evidence_ref=optional(ref("artifact")))))
    publication = obj(schema=literal("procedure.publication.v1"), namespace=key, procedure_id=key,
                      source_ref=ref("source_ref"), pin=ref("pin"), draft_revision=integer(), draft_sha256=digest,
                      manifest=ref("runtime_artifact"), manifest_input=identifier, manifest_schema_ref=obj(id=uri, sha256=digest),
                      published_by=identifier, published_at_ms=integer())
    row = obj(procedure_id=key, source_version=integer(), source_ref=ref("source_ref"),
              source_mode=enum("native", "imported"), reconciliation=enum("native", "unreconciled", "reconciled"))
    publication_data = obj(binding=ref("publication"), binding_ref=ref("source_ref"),
                           jsonld=obj(**{"@id": uri, "@type": array(uri, 4), "@context": {"type": "object"},
                                        "dcterms:subject": obj(**{"@id": uri}),
                                        "dcterms:source": obj(**{"@id": uri}),
                                        "pr:processVersion": obj(**{"@id": uri}),
                                        "pr:executionManifest": obj(**{"@id": uri}),
                                        "pr:manifestSchema": obj(**{"@id": uri}),
                                        "pr:manifestSchemaSha256": digest,
                                        "pr:draftRevision": integer(),
                                        "pr:draftSha256": digest,
                                        "pr:compilationHash": digest,
                                        "pr:manifestSha256": digest,
                                        "pr:manifestInput": identifier,
                                        "pr:authenticatedSubmitter": identifier,
                                        "pr:recordedAtMs": integer()}))
    page_data = obj(rows=array(ref("source_summary"), 25), next_cursor=page["cursor"])
    query_outputs = {
        "procedure.source.get": obj(source=ref("source"), source_ref=ref("source_ref"), jsonld={"type": "object"}),
        "procedure.file.get": obj(artifact=ref("artifact"), content_base64=upload["content_base64"]),
        "procedure.source.history": ref("page"),
        "procedure.source.catalog": ref("page"),
        "procedure.publication.get": ref("publication_data"),
    }
    definitions = {
        "id": identifier, "key": key, "sop": content,
        "store": obj(store_id=uuid, dataset_epoch=uuid, activation_id=uuid),
        "source": source, "source_ref": source_ref, "source_summary": row, "publication": publication,
        "publication_data": publication_data, "page": page_data, "artifact": artifact,
        "runtime_artifact": runtime_artifact, "pin": pin, "original_origin": original_origin,
        "command": {"oneOf": [operation("procedure.command.v1", op, p) for op, p in commands.items()]},
        "query": {"oneOf": [operation("procedure.query.v1", op, p) for op, p in queries.items()]},
        "command_result": response("procedure.result.v1", **{
            name: dict(store=ref("store"), namespace=key, duplicate={"type": "boolean"},
                       result=ref("publication_data" if name == "procedure.publish" else "source_summary")) for name in commands}),
        "query_result": response("procedure.query-result.v1", **{
            name: dict(store=ref("store"), namespace=key, data=value) for name, value in query_outputs.items()}),
        "transport": obj(schema=literal("procedure.transport.v1"), request={"oneOf": [ref("command"), ref("query")]},
                         authority_base64={"type": "string"}),
        "error": obj(schema=literal("procedure.error.v1"), request_id=optional(identifier), code=identifier,
                     retryable={"type": "boolean"}),
        "capabilities": obj(schema=literal("procedure.capabilities.v1"), transport=literal("procedure.transport.v1"),
                            profile_sha256=digest, commands=literal(list(commands)), queries=literal(list(queries))),
    }
    return {"$schema": DIALECT, "$id": "https://zenith-research.ca/process-runtime/procedure/v1/schema", "$defs": definitions}


if __name__ == "__main__":
    (CLIENT / "procedure-v1.schema.json").write_text(json.dumps(contract(), indent=2, sort_keys=True) + "\n")
