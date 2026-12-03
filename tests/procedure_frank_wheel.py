"""Explicit qualification against an installed, reviewed Frank wheel.

Run this module with the selected Frank distribution in a disposable environment.
It is independent of the Runtime suite's optional native-helper tests.
"""
from importlib import metadata
import json
import unittest
from unittest.mock import Mock, patch

from process_runtime.__main__ import main
from process_runtime.compiler import compile_draft
from process_runtime.domain import DomainError, Snapshot, sha256
from process_runtime.procedure_composition import (
    CONFIG_SCHEMA, FRANK_DISTRIBUTION, FRANK_FILES, ProcedureConfigurationError, _load_frank,
    load_procedure_composition,
)
from process_runtime.procedure_profile import MANIFEST
from process_runtime.procedures import ProcedureApplication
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

    def test_installed_frank_requires_exact_modules_version_and_schema(self):
        self.assertEqual(_load_frank(self.selection).__name__, "frank_executor.procedure_manifest")
        for field, bad in (
            ("version", "9.9.9"),
            ("manifest_schema_sha256", "f" * 64),
            ("package_files", {**self.selection["package_files"], "frank_executor/model.py": "f" * 64}),
        ):
            with self.subTest(field=field), self.assertRaises(ProcedureConfigurationError):
                _load_frank({**self.selection, field: bad})
        loaded = metadata.distribution
        with patch("process_runtime.procedure_composition.metadata.distribution",
                   side_effect=metadata.PackageNotFoundError(FRANK_DISTRIBUTION)):
            with self.assertRaisesRegex(ProcedureConfigurationError, "Frank Procedure verifier is unavailable"):
                _load_frank(self.selection)
        self.assertIs(metadata.distribution, loaded)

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

    def test_stale_source_pin_cannot_start_the_procedure_routes(self):
        verifier = self.configure_candidate_catalog()
        authored = fixture.authored()
        authored["semantic_content"]["version"] = "authored-v2"
        self.owner.command("procedure.source.revise", {**authored, "source_ref": self.source_ref})
        write(self.procedure_config, self.config)
        composition = load_procedure_composition(self.procedure_config, verifier)
        with self.assertRaisesRegex(ProcedureConfigurationError, "no longer current"):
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
        self.assertEqual(type(procedures.manifest_verifier).__module__, "frank_executor.procedure_manifest")

    def test_real_frank_callback_reads_owner_files_and_verifies_publication(self):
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


if __name__ == "__main__":
    unittest.main()
