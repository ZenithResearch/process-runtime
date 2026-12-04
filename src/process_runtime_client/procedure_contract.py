"""Wire-only definitions for the independently versioned procedure channel."""
from functools import lru_cache
from importlib.resources import files
import json

from jsonschema import FormatChecker

from .client import RuntimeClientError, StrictValidator


WIRE_SCHEMA_BYTES = files("process_runtime_client").joinpath("procedure-v1.schema.json").read_bytes()
SCHEMA = json.loads(WIRE_SCHEMA_BYTES)


@lru_cache
def _validator(kind):
    return StrictValidator({**SCHEMA, "$ref": "#/$defs/" + kind}, format_checker=FormatChecker())


def validate_wire(value, kind):
    if not _validator(kind).is_valid(value):
        raise RuntimeClientError("incompatible_version")
    return value


def resource_for(value):
    scope = "procedures/" + value["namespace"]
    if value["operation"] == "procedure.source.catalog":
        return scope + "/catalog"
    return scope + "/sources/" + value["payload"]["procedure_id"]
