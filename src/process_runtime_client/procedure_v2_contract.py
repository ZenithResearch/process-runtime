"""Closed wire definitions for the additive Procedure v2 channel."""
from functools import lru_cache
from importlib.resources import files
import json

from jsonschema import FormatChecker

from .client import RuntimeClientError, StrictValidator


SCHEMA = json.loads(files("process_runtime_client").joinpath("procedure-v2.schema.json").read_bytes())
CAPABILITIES = SCHEMA["$defs"]["capabilities"]["properties"]
COMMANDS = tuple(CAPABILITIES["commands"]["const"])
QUERIES = tuple(CAPABILITIES["queries"]["const"])


@lru_cache
def _validator(kind):
    return StrictValidator({**SCHEMA, "$ref": "#/$defs/" + kind}, format_checker=FormatChecker())


def validate_wire(value, kind):
    if not _validator(kind).is_valid(value):
        raise RuntimeClientError("incompatible_version")
    return value
