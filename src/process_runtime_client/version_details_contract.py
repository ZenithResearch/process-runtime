"""Portable exact-version query and result for the separately admitted read."""
from functools import lru_cache
from importlib.resources import files
import json

from .client import RuntimeClientError, StrictValidator


QUERY_SCHEMA = "owner.runtime-version-details-query.v1"
RESULT_SCHEMA = "owner.runtime-version-details-result.v1"
OPERATION = "version.details"
SCHEMA = json.loads(files("process_runtime_client").joinpath("owner-version-details-v1.schema.json").read_bytes())


@lru_cache
def _validator(kind):
    return StrictValidator({**SCHEMA, "$ref": "#/$defs/" + kind})


def validate_wire(value, kind):
    if not _validator(kind).is_valid(value):
        raise RuntimeClientError("incompatible_version")
    return value
