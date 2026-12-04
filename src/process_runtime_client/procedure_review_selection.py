"""Inspect the exact local Frank deployment selected by a Procedure review."""

import hashlib
from importlib import metadata
from importlib.machinery import PathFinder, SourceFileLoader
import os
from pathlib import Path
import re
import stat

from .procedure_contract import validate_wire

FRANK_DISTRIBUTION = "frank-executor"
FRANK_PACKAGE = "frank_executor"
FRANK_FILES = {
    FRANK_PACKAGE: "frank_executor/__init__.py",
    FRANK_PACKAGE + ".model": "frank_executor/model.py",
    FRANK_PACKAGE + ".procedure_manifest": "frank_executor/procedure_manifest.py",
}
MAX_MODULE_BYTES = 1024 * 1024
IDENTITY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")


class FrankSelectionError(ValueError):
    """Safe diagnostic for a mismatch with an installed Frank source pin."""


def _witness(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _capture(source, sha256):
    with os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC), "rb") as held:
        before = os.fstat(held.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid not in (0, os.getuid())
                or before.st_mode & 0o022 or not 0 < before.st_size <= MAX_MODULE_BYTES):
            raise FrankSelectionError("Frank verifier module is invalid")
        path = source.resolve(strict=True)
        raw = held.read(MAX_MODULE_BYTES + 1)
        if (len(raw) != before.st_size or _witness(os.fstat(held.fileno())) != _witness(before)
                or _witness(source.lstat()) != _witness(before) or _witness(path.lstat()) != _witness(before)):
            raise FrankSelectionError("Frank verifier source changed during inspection")
    if hashlib.sha256(raw).hexdigest() != sha256:
        raise FrankSelectionError("Frank module bytes differ from the owner pin")
    return path, raw


def capture_frank_sources(selection, files, pins):
    """Read exactly the approved installed files, without importing them."""
    installed = metadata.distribution(FRANK_DISTRIBUTION)
    if installed.version != selection["version"]:
        raise FrankSelectionError("Frank installed version differs from the owner pin")
    members = {str(path) for path in installed.files or ()}
    sources = {}
    for module, relative in files.items():
        if relative not in members:
            raise FrankSelectionError("Frank verifier is missing from the installed package")
        sources[module] = _capture(Path(installed.locate_file(relative)), pins[relative])
    package = PathFinder.find_spec(FRANK_PACKAGE)
    for name, (expected, _) in sources.items():
        spec = package
        if name != FRANK_PACKAGE and package is not None:
            spec = PathFinder.find_spec(name, package.submodule_search_locations)
        if (spec is None or not isinstance(spec.loader, SourceFileLoader)
                or not isinstance(spec.origin, str) or Path(spec.origin).resolve(strict=True) != expected):
            raise FrankSelectionError("Frank executable modules differ from the installed selection")
    return sources


def _exact(value, fields):
    if type(value) is not dict or value.keys() != set(fields):
        raise ValueError("Expected an exact reviewed Procedure publication selection")
    return value


def verified_role_selection(selection, expected_store):
    """Return the declared adapter roles after checking the selected package bytes.

    The caller still checks that the live Runtime receiver admits the exact
    publication generation and that the immutable source assigns the role.
    """
    _exact(selection, ("source", "frank", "adapters"))
    source = _exact(selection["source"], ("namespace", "procedure_id", "source_ref"))
    validate_wire({"schema": "procedure.query.v1", "operation": "procedure.source.get",
                   "request_id": "procedure-role-selection", "expected_store": expected_store,
                   "namespace": source["namespace"],
                   "payload": {key: source[key] for key in ("procedure_id", "source_ref")}}, "query")
    frank = _exact(selection["frank"], ("version", "package_files", "manifest_schema_sha256", "manifest_sha256"))
    if type(frank["version"]) is not str or not 0 < len(frank["version"]) <= 64:
        raise ValueError("Frank requires an exact installed version pin")
    pins = _exact(frank["package_files"], FRANK_FILES.values())
    if not all(isinstance(pin, str) and re.fullmatch("[0-9a-f]{64}", pin)
               for pin in (*pins.values(), frank["manifest_sha256"], frank["manifest_schema_sha256"])):
        raise ValueError("Frank role selection has an invalid digest")
    capture_frank_sources(frank, FRANK_FILES, pins)
    adapters = selection["adapters"]
    if type(adapters) is not list or not 0 < len(adapters) <= 128:
        raise ValueError("Expected bounded reviewed Frank adapters")
    roles = {}
    for adapter in adapters:
        _exact(adapter, ("adapter_id", "worker", "capabilities", "roles", "tools", "skills", "resources", "reviews"))
        name, selected = adapter["adapter_id"], adapter["roles"]
        if (not isinstance(name, str) or IDENTITY.fullmatch(name) is None or name in roles
                or type(selected) is not list or len(selected) > 128
                or any(not isinstance(role, str) or IDENTITY.fullmatch(role) is None for role in selected)
                or len(set(selected)) != len(selected)):
            raise ValueError("Expected exact declared roles for the selected Frank adapter")
        roles[name] = frozenset(selected)
    return roles
