"""Explicit owner-selected startup for the native Procedure channel."""
from dataclasses import dataclass
from importlib import import_module, metadata, util
from importlib.machinery import PathFinder, SourceFileLoader
import hashlib
import os
from pathlib import Path
import stat

from process_runtime_client.client import RuntimeClientError
from process_runtime_client.procedure_contract import validate_wire

from . import authority
from .domain import Snapshot, digest, identifier
from .procedures import PROCEDURE_OPCODES, ProcedureApplication
from .receiver_config import ConfiguredReceiverVerifier, PinnedReceiverHelper, _array, _closed, _private_json

CONFIG_SCHEMA = "runtime.procedure-configuration.v1"
MAX_CONFIG_BYTES = 262144
FRANK_DISTRIBUTION = "frank-executor"
FRANK_PACKAGE = "frank_executor"
FRANK_FILES = {
    FRANK_PACKAGE: "frank_executor/__init__.py",
    FRANK_PACKAGE + ".model": "frank_executor/model.py",
    FRANK_PACKAGE + ".procedure_manifest": "frank_executor/procedure_manifest.py",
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


def _check_spec(spec, expected):
    if (spec is None or not isinstance(spec.loader, SourceFileLoader)
            or not isinstance(spec.origin, str) or Path(spec.origin).resolve(strict=True) != expected):
        raise ProcedureConfigurationError("Frank executable modules differ from the installed selection")


def _load_frank(selection):
    """Verify the fixed optional package before importing its approved modules."""
    try:
        installed = metadata.distribution(FRANK_DISTRIBUTION)
        if installed.version != selection["version"]:
            raise ProcedureConfigurationError("Frank installed version differs from the owner pin")
        members = {str(path) for path in installed.files or ()}
        paths = {}
        for module, relative in FRANK_FILES.items():
            if relative not in members:
                raise ProcedureConfigurationError("Frank verifier is missing from the installed package")
            source = Path(installed.locate_file(relative))
            info = source.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.getuid())
                    or info.st_mode & 0o022 or not 0 < info.st_size <= 1024 * 1024):
                raise ProcedureConfigurationError("Frank verifier module is invalid")
            path = source.resolve(strict=True)
            with path.open("rb") as module_source:
                actual = hashlib.sha256(module_source.read(1024 * 1024 + 1)).hexdigest()
            if actual != selection["package_files"][relative]:
                raise ProcedureConfigurationError("Frank module bytes differ from the owner pin")
            paths[module] = path
        package = util.find_spec(FRANK_PACKAGE)
        _check_spec(package, paths[FRANK_PACKAGE])
        for module in FRANK_FILES.keys() - {FRANK_PACKAGE}:
            _check_spec(PathFinder.find_spec(module, package.submodule_search_locations), paths[module])
        frank = import_module(FRANK_PACKAGE + ".procedure_manifest")
        if Path(frank.__file__).resolve(strict=True) != paths[frank.__name__]:
            raise ProcedureConfigurationError("Frank verifier import differs from the owner selection")
        if Snapshot.of(frank.procedure_manifest_schema()).digest != selection["manifest_schema_sha256"]:
            raise ProcedureConfigurationError("Frank manifest schema differs from the owner pin")
        return frank
    except ProcedureConfigurationError:
        raise
    except (ImportError, AttributeError, OSError, RuntimeError, TypeError, ValueError) as error:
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

    def qualify(self, procedure, repository, expected_store):
        namespace, procedure_id = self.source["namespace"], self.source["procedure_id"]
        source, ref, _ = procedure._get_source(
            repository, expected_store, namespace, procedure_id, self.source["source_ref"])
        current, _ = repository.source(namespace, procedure_id)
        if current["source_version"] != source["source_version"]:
            raise ProcedureConfigurationError("The selected Procedure source revision is no longer current")
        qualified = self.frank.qualify_procedure_files(
            source, ref, lambda reference: procedure._read_file(repository, reference))
        return self.frank.ProcedureManifestVerifier(
            reviewed_manifest_sha256=self.manifest_sha256, source_files=qualified, adapters=self.adapters)


@dataclass(frozen=True)
class ProcedureComposition:
    expected_store: dict
    verifier: ConfiguredReceiverVerifier
    publication: ReviewedPublication | None

    def bind(self, store):
        """Verify admitted owner storage before exposing the HTTP routes."""
        procedure = ProcedureApplication(store, verifier=self.verifier, audience=self.verifier.audience)
        try:
            with store.transaction() as tx:
                observed = tx.store_info("procedure-startup", {key: self.expected_store[key]
                                                               for key in ("store_id", "dataset_epoch")})
                if any(observed[key] != value for key, value in self.expected_store.items()):
                    raise ProcedureConfigurationError("Procedure store identity or activation differs")
                repository = tx.procedure_repository()
                if repository is None or not repository.physical:
                    raise ProcedureConfigurationError("Procedure requires existing physical owner storage")
                repository.files.directory.check_directory()
                if self.publication is not None:
                    procedure.manifest_verifier = self.publication.qualify(procedure, repository, self.expected_store)
            return procedure
        except ProcedureConfigurationError:
            raise
        except (OSError, ValueError) as error:
            raise ProcedureConfigurationError("The selected Procedure source files or store are unavailable") from error


def _reviewed_publication(value, expected_store):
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
    frank = _load_frank(frank_pin)
    return ReviewedPublication(source, frank, frank_pin["manifest_sha256"],
                               _adapter_registry(selection["adapters"], frank))


def load_procedure_composition(path, verifier):
    """Load the exact, private selection. Storage opens only after this succeeds."""
    try:
        _require_receiver(verifier)
        config = _closed(_private_json(path, MAX_CONFIG_BYTES), ("schema", "expected_store", "publication"))
        if config["schema"] != CONFIG_SCHEMA:
            raise ProcedureConfigurationError("Unsupported Procedure startup configuration")
        expected_store = validate_wire(config["expected_store"], "store")
        publication = config["publication"]
        return ProcedureComposition(expected_store, verifier,
                                    None if publication is None else _reviewed_publication(publication, expected_store))
    except ProcedureConfigurationError:
        raise
    except (OSError, ValueError, TypeError, RuntimeClientError) as error:
        raise ProcedureConfigurationError("Procedure startup configuration is invalid") from error
