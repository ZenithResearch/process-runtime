"""Generate the Procedure v2 channel while preserving the exact v1 resource shapes."""
import json

from export_procedure_contract import CLIENT, array, enum, integer, literal, obj, operation, optional, ref, response, string, with_optional


def contract():
    v1 = json.loads((CLIENT / "procedure-v1.schema.json").read_bytes())
    retained = v1["$defs"]
    legacy_commands = {variant["properties"]["operation"]["const"]: variant["properties"]["payload"]["properties"]
                       for variant in retained["command"]["oneOf"]}
    import_original = legacy_commands["procedure.source.import"]["originals"]["items"]
    replacements = {"oneOf": [
        obj(action=literal("retain"), name=ref("key"), artifact=ref("artifact")),
        with_optional(obj(action=literal("upload"), **{
            key: import_original["properties"][key] for key in import_original["required"]
        }), origin=ref("original_origin")),
    ]}
    originals = {"oneOf": [
        obj(choice=literal("keep")),
        obj(choice=literal("replace"), entries={**array(replacements, 64), "minItems": 1},
            asserted_original_author=legacy_commands["procedure.source.import"]["asserted_original_author"]),
    ]}
    commands = {
        "procedure.source.create": obj(**legacy_commands["procedure.source.create"], display_metadata=ref("display_metadata")),
        "procedure.source.import": obj(**legacy_commands["procedure.source.import"], display_metadata=ref("display_metadata")),
        "procedure.source.revise": obj(**legacy_commands["procedure.source.revise"],
                                       display_metadata=optional(ref("display_metadata")), originals=originals),
    }
    page = next(variant["properties"]["payload"]["properties"] for variant in retained["query"]["oneOf"]
                if variant["properties"]["operation"]["const"] == "procedure.source.catalog")
    source = {"procedure_id": ref("key"), "source_ref": ref("source_ref")}
    locator = {"procedure_id": ref("key"), "original_request_id": ref("id"), "original_request_digest": ref("digest")}
    queries = {
        "procedure.source.catalog": obj(**page),
        "procedure.publication.list": obj(**source, **page),
        "procedure.publication.eligibility": obj(**source, binding_ref=ref("source_ref"), pin=ref("pin")),
        "procedure.command.result.get": {"oneOf": [
            obj(**locator, original_wire_version=literal(version), original_operation=enum(*operations))
            for version, operations in ((1, legacy_commands), (2, commands))
        ]},
    }
    result_slot = {"store": ref("store"), "namespace": ref("key")}
    query_outputs = {
        "procedure.source.catalog": obj(rows=array(ref("display_row"), 25), next_cursor=page["cursor"]),
        "procedure.publication.list": obj(**source, rows=array(ref("publication_row"), 25), next_cursor=page["cursor"]),
        "procedure.publication.eligibility": obj(**source, binding_ref=ref("source_ref"), pin=ref("pin"),
            observed_at_ms=integer(), selection_digest=optional(ref("digest")),
            eligibility=enum("eligible", "source_superseded", "selection_unavailable", "selection_mismatch")),
        "procedure.command.result.get": {"oneOf": [
            obj(status=literal("absent")),
            obj(status=literal("committed"), original_request_digest=ref("digest"),
                original_result={"oneOf": [ref("legacy_command_result"), ref("command_result")]}),
        ]},
    }
    reused = ("id", "key", "sop", "store", "source", "source_ref", "source_summary", "publication",
              "publication_data", "artifact", "runtime_artifact", "pin", "original_origin")
    definitions = {
        **{name: retained[name] for name in reused},
        "digest": retained["source_ref"]["properties"]["sha256"],
        "legacy_command_result": retained["command_result"],
        "display_metadata": with_optional(obj(title=string(maximum=120)), summary={"type": "string", "maxLength": 1000}),
        "display_row": obj(**retained["source_summary"]["properties"], display_metadata=optional(ref("display_metadata")),
                           recorded_at_ms=integer()),
        "publication_row": obj(binding_ref=ref("source_ref"), pin=ref("pin"), manifest=ref("runtime_artifact"),
                               published_at_ms=integer()),
        "command": {"oneOf": [operation("procedure.command.v2", op, payload) for op, payload in commands.items()]},
        "query": {"oneOf": [operation("procedure.query.v2", op, payload) for op, payload in queries.items()]},
        "command_result": response("procedure.result.v2", **{
            name: {**result_slot, "duplicate": {"type": "boolean"}, "result": ref("display_row")} for name in commands
        }),
        "query_result": response("procedure.query-result.v2", **{
            name: {**result_slot, "data": shape} for name, shape in query_outputs.items()
        }),
        "transport": obj(schema=literal("procedure.transport.v2"), request={"oneOf": [ref("command"), ref("query")]},
                         authority_base64={"type": "string"}),
        "error": obj(**{**retained["error"]["properties"], "schema": literal("procedure.error.v2")}),
        "capabilities": obj(schema=literal("procedure.capabilities.v2"), transport=literal("procedure.transport.v2"),
                            profile_sha256=ref("digest"), commands=literal(list(commands)), queries=literal(list(queries))),
    }
    return {"$schema": v1["$schema"], "$id": "https://zenith-research.ca/process-runtime/procedure/v2/schema",
            "$defs": definitions}


if __name__ == "__main__":
    (CLIENT / "procedure-v2.schema.json").write_text(json.dumps(contract(), indent=2, sort_keys=True) + "\n")
