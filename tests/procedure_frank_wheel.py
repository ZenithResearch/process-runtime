"""Explicit qualification against an installed, reviewed Frank wheel.

Run this module with the selected Frank distribution in a disposable environment.
It is independent of the Runtime suite's optional native-helper tests.
"""
from importlib import metadata
from importlib.machinery import SourceFileLoader
from importlib.util import find_spec
import builtins
import json
from pathlib import Path
import py_compile
import sys
import unittest
from unittest.mock import Mock, patch

from process_runtime.__main__ import main
from process_runtime import procedure_composition as composition
from process_runtime.compiler import compile_draft
from process_runtime.domain import DomainError, Snapshot, sha256
from process_runtime.procedure_composition import (
    CONFIG_SCHEMA, FRANK_DISTRIBUTION, FRANK_FILES, FRANK_PACKAGE, ProcedureConfigurationError, _load_frank,
    load_procedure_composition,
)
from process_runtime.procedure_profile import MANIFEST
from process_runtime.procedures import ProcedureApplication
from process_runtime_client.procedure_review_selection import verified_role_selection
from process_runtime.receiver_config import load_receiver_configuration
from test_procedure_composition import _StartupFixture, write
import test_procedures as fixture


class InstalledFrankProcedureStartup(_StartupFixture):
    def setUp(self):
        super().setUp()
        try:
            distribution = metadata.distribution(FRANK_DISTRIBUTION)
        except metadata.PackageNotFoundError:
            self.fail("Install the exact disposable Frank wheel before running this qualification")
        if not set(FRANK_FILES.values()) <= {str(path) for path in distribution.files or ()}:
            self.fail("Install the exact disposable Frank wheel before running this qualification")
        from frank_executor.procedure_manifest import procedure_manifest_schema
        self.selection = {
            "version": distribution.version,
            "package_files": {name: sha256(distribution.locate_file(name).read_bytes()) for name in FRANK_FILES.values()},
            "manifest_schema_sha256": Snapshot.of(procedure_manifest_schema()).digest,
            "manifest_sha256": "a" * 64,
        }
        self.owner = fixture.ProcedureTests()
        self.owner.setUp()
        self.addCleanup(self.owner.tearDown)
        self.source_ref = self.owner.command("procedure.source.create", fixture.authored())["result"]["source_ref"]
        self.source = self.owner.read("procedure.source.get", {"procedure_id": "review", "source_ref": self.source_ref})["source"]
        self.worker = {"id": "fixture-worker", "revision": "v1", "sha256": "b" * 64}
        self.resource = {"id": "notes.source", "revision": "v1", "sha256": "c" * 64}
        self.publication = {
            "source": {"namespace": "owned", "procedure_id": "review", "source_ref": self.source_ref},
            "frank": self.selection,
            "adapters": [{"adapter_id": "fixture-adapter", "worker": self.worker,
                          "capabilities": ["notes.capture"], "roles": ["reviewer"],
                          "tools": [], "skills": [], "resources": [self.resource], "reviews": []}],
        }
        self.config = {"schema": CONFIG_SCHEMA, "expected_store": self.owner.identity, "publication": self.publication}

    def test_sdk_role_selection_reads_the_exact_installed_pins(self):
        self.assertEqual(verified_role_selection(self.publication, self.owner.identity),
                         {"fixture-adapter": frozenset({"reviewer"})})
        wrong = {**self.selection, "package_files": {**self.selection["package_files"],
                                                    "frank_executor/model.py": "f" * 64}}
        with self.assertRaises(ValueError):
            verified_role_selection({**self.publication, "frank": wrong}, self.owner.identity)

    def test_reviewed_case_assembler_shares_the_exact_private_manifest_class(self):
        distribution = metadata.distribution(FRANK_DISTRIBUTION)
        assembler_files = set(composition.FRANK_ASSEMBLER_FILES.values())
        if find_spec("service_management") is None or not assembler_files <= set(map(str, distribution.files or ())):
            self.skipTest("Install the reviewed Frank assembler and Service wheel for Case composition")
        pins = {name: sha256(distribution.locate_file(name).read_bytes()) for name in assembler_files}
        legacy = composition._reviewed_publication(self.publication, self.owner.identity)
        selected, assembler = composition._reviewed_case_publication(self.publication, self.owner.identity, pins)
        self.assertEqual(legacy.review_sha256, selected.review_sha256)
        self.assertIsNot(legacy.frank.ProcedureManifestVerifier, selected.frank.ProcedureManifestVerifier)
        self.assertIs(assembler.assemble_case_proposal.__globals__["ProcedureManifestVerifier"],
                      selected.frank.ProcedureManifestVerifier)
        self.assertNotIn(selected.frank.__name__, sys.modules)
        self.assertNotIn(assembler.__name__, sys.modules)
        for name in pins:
            with self.subTest(name=name), self.assertRaises(ProcedureConfigurationError):
                composition._reviewed_case_publication(self.publication, self.owner.identity, {**pins, name: "0" * 64})
        with self.assertRaises(ValueError):
            composition._reviewed_case_publication(self.publication, self.owner.identity, {})

    def test_installed_frank_requires_exact_modules_version_and_schema(self):
        frank = _load_frank(self.selection)
        self.assertTrue(frank.__name__.endswith(".procedure_manifest"))
        self.assertEqual(frank.__file__,
                         str(metadata.distribution(FRANK_DISTRIBUTION).locate_file(FRANK_FILES[FRANK_PACKAGE + ".procedure_manifest"])))
        for field, bad in (
            ("version", "9.9.9"),
            ("manifest_schema_sha256", "f" * 64),
            ("package_files", {**self.selection["package_files"], "frank_executor/model.py": "f" * 64}),
        ):
            with self.subTest(field=field), self.assertRaises(ProcedureConfigurationError):
                _load_frank({**self.selection, field: bad})
        loaded = metadata.distribution
        with patch("process_runtime_client.procedure_review_selection.metadata.distribution",
                   side_effect=metadata.PackageNotFoundError(FRANK_DISTRIBUTION)):
            with self.assertRaisesRegex(ProcedureConfigurationError, "Frank Procedure verifier is unavailable"):
                _load_frank(self.selection)
        self.assertIs(metadata.distribution, loaded)

    def copy_pinned_package(self):
        installed = metadata.distribution(FRANK_DISTRIBUTION)
        selected = self.root / "qualified"
        for relative in FRANK_FILES.values():
            path = selected / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(installed.locate_file(relative).read_bytes())
            path.chmod(0o600)
        copy = Mock(version=installed.version, files=installed.files, locate_file=selected.joinpath)
        return selected, copy

    def test_executes_source_with_normal_pyc_and_preloaded_package_present(self):
        import frank_executor.model as normal_model
        import frank_executor.procedure_manifest as normal_manifest

        selected, installed = self.copy_pinned_package()
        for relative in FRANK_FILES.values():
            self.assertTrue(Path(py_compile.compile(str(selected / relative), doraise=True)).is_file())
        old_loader = SourceFileLoader.get_code

        def no_cache_loader(loader, fullname):
            if fullname in FRANK_FILES or fullname.startswith("_process_runtime_frank_"):
                raise AssertionError("Qualified Frank source must bypass normal module caching")
            return old_loader(loader, fullname)

        before = set(sys.modules)
        with (
            patch.object(metadata, "distribution", return_value=installed),
            patch.object(sys, "path", [str(selected), *sys.path]),
            patch.object(SourceFileLoader, "get_code", no_cache_loader),
        ):
            qualified = _load_frank(self.selection)
        self.assertIsNot(qualified, normal_manifest)
        self.assertIsNot(qualified.Rejected, normal_model.Rejected)
        self.assertEqual(qualified.procedure_manifest_schema(), normal_manifest.procedure_manifest_schema())
        self.assertIs(sys.modules[normal_manifest.__name__], normal_manifest)
        self.assertFalse(any(name.startswith("_process_runtime_frank_") for name in sys.modules.keys() - before))

    def test_rejects_normal_import_resolution_to_a_different_package(self):
        selected, installed = self.copy_pinned_package()
        # Selection still witnesses the exact copy, while normal imports would
        # now resolve to the independently installed original package.
        self.assertNotIn(str(selected), sys.path)
        with patch.object(metadata, "distribution", return_value=installed):
            with self.assertRaisesRegex(ProcedureConfigurationError, "modules differ from the installed selection"):
                _load_frank(self.selection)

    def test_rejects_named_file_replacement_during_capture(self):
        selected, installed = self.copy_pinned_package()
        original = selected / FRANK_FILES[FRANK_PACKAGE]
        replacement = original.with_name("replacement.py")
        replacement.write_bytes(original.read_bytes() + b"\n# harmless changed source\n")

        def replaced_before_lstat(path):
            if path == original:
                replacement.replace(original)
            return real_lstat(path)

        real_lstat = Path.lstat
        with (
            patch.object(metadata, "distribution", return_value=installed),
            patch.object(sys, "path", [str(selected), *sys.path]),
            patch.object(Path, "lstat", replaced_before_lstat),
        ):
            with self.assertRaisesRegex(ProcedureConfigurationError, "source changed during inspection"):
                _load_frank(self.selection)

    def test_compile_consumes_captured_bytes_after_source_replacement(self):
        selected, installed = self.copy_pinned_package()
        captures = {str(selected / name): (selected / name).read_bytes() for name in FRANK_FILES.values()}
        original = selected / FRANK_FILES[FRANK_PACKAGE + ".procedure_manifest"]
        old_execute, old_compile = composition._execute_frank_sources, builtins.compile
        compiled = {}

        def change_path_after_capture(sources):
            replacement = original.with_name("replacement.py")
            replacement.write_bytes(original.read_bytes() + b"\n# harmless changed source\n")
            replacement.replace(original)
            return old_execute(sources)

        def record_compile(raw, path, *args, **kwargs):
            if path in captures:
                compiled[path] = raw
            return old_compile(raw, path, *args, **kwargs)

        with (
            patch.object(metadata, "distribution", return_value=installed),
            patch.object(sys, "path", [str(selected), *sys.path]),
            patch.object(composition, "_execute_frank_sources", side_effect=change_path_after_capture),
            patch.object(builtins, "compile", side_effect=record_compile),
        ):
            qualified = _load_frank(self.selection)
        self.assertEqual(compiled, captures)
        self.assertNotEqual(original.read_bytes(), captures[str(original)])
        self.assertEqual(Snapshot.of(qualified.procedure_manifest_schema()).digest, self.selection["manifest_schema_sha256"])

    def test_owner_config_is_closed_and_denies_wrong_store_and_source(self):
        verifier = self.configure_candidate_catalog()
        for field, value in (("plugin", "arbitrary.module"), ("adapters", [])):
            write(self.procedure_config, {**self.config, "publication": {**self.publication, field: value}})
            with self.assertRaises(ProcedureConfigurationError):
                load_procedure_composition(self.procedure_config, verifier)
        wrong_store = {**self.owner.identity, "activation_id": self.owner.identity["store_id"]}
        wrong_source = {**self.publication["source"], "source_ref": {**self.source_ref, "sha256": "d" * 64}}
        for wrong in ({"expected_store": wrong_store}, {"publication": {**self.publication, "source": wrong_source}}):
            write(self.procedure_config, {**self.config, **wrong})
            composition = load_procedure_composition(self.procedure_config, verifier)
            with self.assertRaises(ProcedureConfigurationError):
                composition.bind(self.owner.store)

    def test_cli_routes_only_after_qualified_existing_source_and_catalog(self):
        self.configure_candidate_catalog()
        write(self.procedure_config, self.config)
        server = Mock()
        self.owner.store.close()
        with patch("process_runtime.__main__.make_server", return_value=server) as factory:
            main(self.cli(self.owner.path))
        server.serve_forever.assert_called_once_with()
        server.server_close.assert_called_once_with()
        procedures = factory.call_args.kwargs["procedures"]
        self.assertIsInstance(procedures.verifier, type(load_receiver_configuration(self.receiver_config)))
        self.assertTrue(type(procedures.manifest_verifier).__module__.endswith(".procedure_manifest"))

    def test_reviewed_publication_remains_recoverable_after_source_revision_and_restart(self):
        verifier = self.configure_candidate_catalog()
        payload = self.owner.prepare_publication(self.source_ref)
        draft = json.loads(fixture.WIRE.read_bytes())
        draft["inputs"]["manifest"] = {"kind": "artifact"}
        step = draft["steps"][0]
        step["inputs"]["manifest"] = {"kind": "artifact"}
        step["bindings"]["manifest"] = {"source": "run_input", "name": "manifest"}
        compiled = compile_draft(draft).snapshot.value
        selected_adapter = self.publication["adapters"][0]
        selected_adapter["capabilities"] = compiled["steps"][0]["capabilities"]
        selected_adapter["resources"] = [
            {**self.resource, "id": resource} for resource in compiled["steps"][0]["resources"]
        ]
        references = [self.source["rendered_document_ref"], self.source["instruction_refs"][0]["artifact"]]
        raw = Snapshot.of({
            "schema": "frank.procedure-execution-manifest.v1", "source_ref": self.source_ref,
            "source_files": references, "pin": payload["pin"], "manifest_input": "manifest",
            "steps": [{"step_id": "capture", "adapter_id": "fixture-adapter", "worker": self.worker,
                       "tools": [], "skills": [], "resources": selected_adapter["resources"], "reviews": [],
                       "instruction_files": references[1:]}],
        }).text.encode()
        self.publication["frank"]["manifest_sha256"] = sha256(raw)
        write(self.procedure_config, self.config)
        composition = load_procedure_composition(self.procedure_config, verifier)
        app = composition.bind(self.owner.store)
        # Ingress cannot yet produce genuine Procedure contexts. Exercise the
        # real composed callback through disposable owner admission only.
        application = ProcedureApplication(self.owner.store, verifier=self.owner.verifier,
                                           manifest_verifier=app.manifest_verifier, clock=lambda: fixture.NOW)
        payload["manifest"] = self.owner.artifact(raw + b"\n", media_type=MANIFEST)
        command = self.owner.request("procedure.publish", payload, command=True)
        with self.assertRaises(DomainError) as rejection:
            application.execute(command, fixture.proof(command))
        self.assertEqual(rejection.exception.code, "forbidden")
        payload["manifest"] = self.owner.artifact(raw, media_type=MANIFEST)
        command = self.owner.request("procedure.publish", payload, command=True)
        result = application.execute(command, fixture.proof(command))
        self.assertEqual(result["result"]["binding"]["manifest"], payload["manifest"])
        self.assertEqual(result["result"]["binding"]["manifest_schema_ref"]["sha256"],
                         self.selection["manifest_schema_sha256"])

        authored = fixture.authored()
        authored["semantic_content"]["version"] = "authored-v2"
        revised = self.owner.command("procedure.source.revise", {**authored, "source_ref": self.source_ref})["result"]
        self.owner.store.close()
        self.owner.reopen()
        restarted = load_procedure_composition(self.procedure_config, verifier).bind(self.owner.store)
        self.assertIsNone(restarted.manifest_verifier)
        self.owner.app = ProcedureApplication(self.owner.store, verifier=self.owner.verifier,
                                              manifest_verifier=restarted.manifest_verifier, clock=lambda: fixture.NOW)
        selector = {key: payload[key] for key in ("procedure_id", "source_ref", "pin")}
        historical = self.owner.read("procedure.source.get", {key: selector[key] for key in ("procedure_id", "source_ref")})
        self.assertEqual(historical["source"], self.source)
        self.assertEqual(self.owner.read("procedure.publication.get", selector), result["result"])
        self.assertEqual(self.owner.app.execute(command, fixture.proof(command)), {**result, "duplicate": True})
        self.owner.rejected("version_conflict", self.owner.command, "procedure.publish", payload)
        new_payload = {**payload, "source_ref": revised["source_ref"]}
        self.owner.rejected("not_ready", self.owner.command, "procedure.publish", new_payload)
        run = {"run_id": "existing-publication-run", "pin": payload["pin"],
               "inputs": {"notes": "Reviewed", "manifest": payload["manifest"]}}
        self.assertEqual(self.owner.runtime_command("run.create", run)["result"]["pin"], payload["pin"])
        self.owner.verifier.revoked = True
        self.owner.rejected("forbidden", self.owner.app.execute, command, fixture.proof(command))


if __name__ == "__main__":
    unittest.main()
