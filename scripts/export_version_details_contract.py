"""Export the separately scoped Runtime exact-version read contract."""
import json
from pathlib import Path

from process_runtime.contracts import DRAFT, ID, PIN, PORTS, STEP, TEXT, TIME, VALUE_TYPE, VERSION, obj


def contract():
    uuid = {"type": "string", "pattern": "^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}(?![\\s\\S])"}
    store = obj({name: uuid for name in ("store_id", "dataset_epoch", "activation_id")})
    step_ids = {"type": "array", "maxItems": 1000, "items": ID, "uniqueItems": True}
    compiled = obj({
        "schema": {"const": "process.compiled.v1"}, "compiler": TEXT, "process_id": ID, "inputs": PORTS,
        "steps": {"type": "array", "minItems": 1, "maxItems": 1000, "items": STEP},
        "roots": step_ids, "topological_order": step_ids,
        "ancestors": {"type": "object", "propertyNames": ID, "maxProperties": 1000, "additionalProperties": step_ids},
    }, {"title": TEXT})
    common = {"request_id": ID, "operation": {"const": "version.details"}}
    query = obj({"schema": {"const": "owner.runtime-version-details-query.v1"}, **common,
                 "expected_store": store, "payload": obj({"pin": PIN})})
    result = obj({"schema": {"const": "owner.runtime-version-details-result.v1"}, **common, "data": obj({
        "store": store, "pin": PIN, "source_revision": VERSION, "source_draft": DRAFT, "compiled": compiled,
        "observed_at_ms": TIME,
    })})
    return {"$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "urn:zenith:process-runtime:owner-version-details:v1",
            "$defs": {"query": query, "result": result, "value_type": VALUE_TYPE}}


if __name__ == "__main__":
    path = Path(__file__).resolve().parents[1] / "src/process_runtime_client/owner-version-details-v1.schema.json"
    path.write_text(json.dumps(contract(), indent=2, sort_keys=True) + "\n")
