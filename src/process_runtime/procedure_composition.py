"""Explicit owner-selected startup for the native Procedure channel."""
from dataclasses import dataclass
from importlib import metadata, util
from importlib.machinery import PathFinder, SourceFileLoader
import hashlib
import os
from pathlib import Path
import stat
import sys
import uuid

from process_runtime_client.client import RuntimeClientError
from process_runtime_client.procedure_contract import validate_wire

from . import authority
from .domain import Snapshot, digest, identifier
from .procedures import PROCEDURE_OPCODES, ProcedureApplication
from .receiver_config import ConfiguredReceiverVerifier, PinnedReceiverHelper, _array, _closed, _private_json

CONFIG_SCHEMA = "runtime.procedure-configuration.v1"
V2_CONFIG_SCHEMA = "runtime.procedure-configuration.v2"
MAX_CONFIG_BYTES = 262144
MAX_MODULE_BYTES = 1024 * 1024
FRANK_DISTRIBUTION = "frank-executor"
FRANK_PACKAGE = "frank_executor"
FRANK_FILES = {
    FRANK_PACKAGE: "frank_executor/__init__.py",
    FRANK_PACKAGE + ".model": "frank_executor/model.py",
    FRANK_PACKAGE + ".procedure_manifest": "frank_executor/procedure_manifest.py",
}
FRANK_ASSEMBLER_FILES = {
    FRANK_PACKAGE + ".case_proposal": "frank_executor/case_proposal.py",
    FRANK_PACKAGE + ".reviewed_case_proposal": "frank_executor/reviewed_case_proposal.py",
}
PIN_GROUPS = ("tools", "skills", "resources", "reviews")


class ProcedureConfigurationError(ValueError):
    """Safe public startup diagnostic."""


def _require_receiver(verifier):
    if (not isinstance(verifier, ConfiguredReceiverVerifier)
            or not isinstance(verifier.native_helper, PinnedReceiverHelper)):
        raise ProcedureConfigurationError("Procedure requires the configured native Runtime receiver")
    verifier.native_helper.check_available()
    catalog = verifier.load_policy()
    descriptor_names = {name for name, _, _ in catalog.descriptors}
    if any(authority.ALL_OPCODES.get(operation) != opcode or
           f"runtime.{operation}.v1" not in descriptor_names
           for operation, opcode in PROCEDURE_OPCODES.items()):
        raise ProcedureConfigurationError("Procedure native operations and descriptors are unavailable")
    return descriptor_names


def _check_spec(spec, expected):
    if (spec is None or not isinstance(spec.loader, SourceFileLoader)
            or not isinstance(spec.origin, str) or Path(spec.origin).resolve(strict=True) != expected):
        raise ProcedureConfigurationError("Frank executable modules differ from the installed selection")


def _file_witness(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _capture_frank_source(source, sha256):
    """Read and witness the exact bytes that will be compiled."""
    with os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC), "rb") as held:
        before = os.fstat(held.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid not in (0, os.getuid())
                or before.st_mode & 0o022 or not 0 < before.st_size <= MAX_MODULE_BYTES):
            raise ProcedureConfigurationError("Frank verifier module is invalid")
        path = source.resolve(strict=True)
        raw = held.read(MAX_MODULE_BYTES + 1)
        if (len(raw) != before.st_size or _file_witness(os.fstat(held.fileno())) != _file_witness(before)
                or _file_witness(source.lstat()) != _file_witness(before)
                or _file_witness(path.lstat()) != _file_witness(before)):
            raise ProcedureConfigurationError("Frank verifier source changed during inspection")
    if hashlib.sha256(raw).hexdigest() != sha256:
        raise ProcedureConfigurationError("Frank module bytes differ from the owner pin")
    return path, raw


def _execute_frank_sources(sources):
    """Compose the fixed Frank relative imports from the approved source snapshot."""
    namespace = "_process_runtime_frank_" + uuid.uuid4().hex
    loaded = {}
    try:
        for original, (path, raw) in sources.items():
            name = namespace + original.removeprefix(FRANK_PACKAGE)
            if name in sys.modules:
                raise ProcedureConfigurationError("Frank verifier composition namespace is already occupied")
            spec = util.spec_from_loader(name, loader=None, origin=str(path), is_package=name == namespace)
            module = util.module_from_spec(spec)
            module.__file__ = str(path)
            # The private package has an empty import path. Only these captured
            # modules can satisfy its relative imports, including .model.
            sys.modules[name] = loaded[name] = module
            exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
        return {original: loaded[namespace + original.removeprefix(FRANK_PACKAGE)] for original in sources}
    finally:
        for name in reversed(loaded):
            if sys.modules.get(name) is loaded[name]:
                del sys.modules[name]


def _load_frank(selection):
    return _load_frank_modules(selection, {})[FRANK_PACKAGE + ".procedure_manifest"]


def _load_frank_modules(selection, assembler_file_pins):
    """Verify the fixed optional package and execute only its captured source."""
    try:
        installed = metadata.distribution(FRANK_DISTRIBUTION)
        if installed.version != selection["version"]:
            raise ProcedureConfigurationError("Frank installed version differs from the owner pin")
        members = {str(path) for path in installed.files or ()}
        sources = {}
        files = {**FRANK_FILES, **(FRANK_ASSEMBLER_FILES if assembler_file_pins else {})}
        pins = {**selection["package_files"], **assembler_file_pins}
        for module, relative in files.items():
            if relative not in members:
                raise ProcedureConfigurationError("Frank verifier is missing from the installed package")
            sources[module] = _capture_frank_source(Path(installed.locate_file(relative)), pins[relative])
        package = PathFinder.find_spec(FRANK_PACKAGE)
        _check_spec(package, sources[FRANK_PACKAGE][0])
        for module in files.keys() - {FRANK_PACKAGE}:
            _check_spec(PathFinder.find_spec(module, package.submodule_search_locations), sources[module][0])
        modules = _execute_frank_sources(sources)
        frank = modules[FRANK_PACKAGE + ".procedure_manifest"]
        if Snapshot.of(frank.procedure_manifest_schema()).digest != selection["manifest_schema_sha256"]:
            raise ProcedureConfigurationError("Frank manifest schema differs from the owner pin")
        return modules
    except ProcedureConfigurationError:
        raise
    except (ImportError, AttributeError, OSError, RuntimeError, SyntaxError, TypeError, ValueError) as error:
        raise ProcedureConfigurationError("Frank Procedure verifier is unavailable") from error


def _adapter_registry(values, frank):
    def pin(value):
        return frank.ManifestPin(**_closed(value, ("id", "revision", "sha256")))

    def unique(values, getter):
        entries = [getter(value) for value in _array(values, 128)]
        if len(set(entries)) != len(entries):
            raise ProcedureConfigurationError("Trusted Frank adapter entries must be unique")
        return frozenset(entries)

    adapters = {}
    for value in _array(values, 128):
        _closed(value, ("adapter_id", "worker", "capabilities", "roles", *PIN_GROUPS))
        name = identifier(value["adapter_id"])
        if name in adapters:
            raise ProcedureConfigurationError("Trusted Frank adapters must be unique")
        adapters[name] = frank.TrustedManifestAdapter(
            worker=pin(value["worker"]), capabilities=unique(value["capabilities"], identifier),
            roles=unique(value["roles"], identifier),
            **{group: unique(value[group], pin) for group in PIN_GROUPS},
        )
    if not adapters:
        raise ProcedureConfigurationError("Procedure requires an explicit trusted Frank adapter registry")
    return adapters


@dataclass(frozen=True)
class ReviewedPublication:
    source: dict
    frank: object
    manifest_sha256: str
    adapters: dict
    review_sha256: str

    def qualify(self, procedure, repository, expected_store):
        namespace, procedure_id = self.source["namespace"], self.source["procedure_id"]
        source, ref, _ = procedure._get_source(
            repository, expected_store, namespace, procedure_id, self.source["source_ref"])
        current, _ = repository.source(namespace, procedure_id)
        if current["source_version"] != source["source_version"]:
            # An earlier review cannot enable fresh publication. The exact
            # historical source and its committed results are still readable.
            return None
        qualified = self.frank.qualify_procedure_files(
            source, ref, lambda reference: procedure._read_file(repository, reference))
        return self.frank.ProcedureManifestVerifier(
            reviewed_manifest_sha256=self.manifest_sha256, source_files=qualified, adapters=self.adapters)


@dataclass(frozen=True)
class ProcedureComposition:
    expected_store: dict
    verifier: ConfiguredReceiverVerifier
    publication: ReviewedPublication | None
    enable_v2: bool = False

    def bind(self, store):
        """Verify admitted owner storage before exposing the HTTP routes."""
        procedure = ProcedureApplication(store, verifier=self.verifier, audience=self.verifier.audience,
                                         enable_v2=self.enable_v2)
        try:
            with store.transaction() as tx:
                observed = tx.store_info("procedure-startup", {key: self.expected_store[key]
                                                               for key in ("store_id", "dataset_epoch")})
                if any(observed[key] != value for key, value in self.expected_store.items()):
                    raise ProcedureConfigurationError("Procedure store identity or activation differs")
                repository = tx.procedure_repository()
                if repository is None or not repository.physical:
                    raise ProcedureConfigurationError("Procedure requires existing physical owner storage")
                if self.enable_v2 and not repository.discovery:
                    raise ProcedureConfigurationError("Procedure v2 requires the reviewed discovery storage migration")
                repository.files.directory.check_directory()
                if self.publication is not None:
                    procedure.manifest_verifier = self.publication.qualify(procedure, repository, self.expected_store)
                    if procedure.manifest_verifier is not None:
                        procedure.publication_selection = Snapshot.of({
                            "store": self.expected_store, "source": self.publication.source,
                            "manifest_sha256": self.publication.manifest_sha256,
                            "review_sha256": self.publication.review_sha256,
                        })
            return procedure
        except ProcedureConfigurationError:
            raise
        except (OSError, ValueError) as error:
            raise ProcedureConfigurationError("The selected Procedure source files or store are unavailable") from error


def _publication_selection(value, expected_store):
    selection = _closed(value, ("source", "frank", "adapters"))
    source = _closed(selection["source"], ("namespace", "procedure_id", "source_ref"))
    validate_wire({"schema": "procedure.query.v1", "operation": "procedure.source.get",
                   "request_id": "procedure-startup", "expected_store": expected_store,
                   "namespace": source["namespace"],
                   "payload": {key: source[key] for key in ("procedure_id", "source_ref")}}, "query")
    frank_pin = _closed(selection["frank"],
                        ("version", "package_files", "manifest_schema_sha256", "manifest_sha256"))
    if type(frank_pin["version"]) is not str or not 0 < len(frank_pin["version"]) <= 64:
        raise ProcedureConfigurationError("Frank requires an exact installed version pin")
    for name in ("manifest_schema_sha256", "manifest_sha256"):
        digest(frank_pin[name])
    for item in _closed(frank_pin["package_files"], FRANK_FILES.values()).values():
        digest(item)
    return selection


def _publication_from_selection(selection, frank):
    return ReviewedPublication(selection["source"], frank, selection["frank"]["manifest_sha256"],
                               _adapter_registry(selection["adapters"], frank), Snapshot.of(selection).digest)


def _reviewed_publication(value, expected_store):
    selection = _publication_selection(value, expected_store)
    return _publication_from_selection(selection, _load_frank(selection["frank"]))


def _reviewed_case_publication(value, expected_store, assembler_file_pins):
    """Load the exact reviewed assembler and manifest verifier as one private Frank package."""
    selection = _publication_selection(value, expected_store)
    assembler_pins = _closed(assembler_file_pins, FRANK_ASSEMBLER_FILES.values())
    for item in assembler_pins.values():
        digest(item)
    modules = _load_frank_modules(selection["frank"], assembler_pins)
    publication = _publication_from_selection(selection, modules[FRANK_PACKAGE + ".procedure_manifest"])
    return publication, modules[FRANK_PACKAGE + ".reviewed_case_proposal"]


def load_procedure_composition(path, verifier):
    """Load the exact, private selection. Storage opens only after this succeeds."""
    try:
        descriptor_names = _require_receiver(verifier)
        config = _closed(_private_json(path, MAX_CONFIG_BYTES), ("schema", "expected_store", "publication"))
        if config["schema"] not in (CONFIG_SCHEMA, V2_CONFIG_SCHEMA):
            raise ProcedureConfigurationError("Unsupported Procedure startup configuration")
        enable_v2 = config["schema"] == V2_CONFIG_SCHEMA
        if enable_v2 and any(f"runtime.{operation}.v2" not in descriptor_names for operation in authority.PROCEDURE_V2_OPCODES):
            raise ProcedureConfigurationError("Procedure v2 native descriptors are unavailable")
        expected_store = validate_wire(config["expected_store"], "store")
        publication = config["publication"]
        return ProcedureComposition(expected_store, verifier,
                                    None if publication is None else _reviewed_publication(publication, expected_store),
                                    enable_v2)
    except ProcedureConfigurationError:
        raise
    except (OSError, ValueError, TypeError, RuntimeClientError) as error:
        raise ProcedureConfigurationError("Procedure startup configuration is invalid") from error
