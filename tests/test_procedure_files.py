"""Exact physical file recovery at the Procedure/SQLite commit boundary."""
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import unittest
from unittest.mock import patch
from uuid import uuid4

from process_runtime import procedure_sqlite
from process_runtime.domain import Snapshot, sha256
from process_runtime.procedure_files import ProcedureObjectDirectory
from process_runtime.sqlite_store import SQLiteStore
import test_procedures as fixtures


STORE_FIELDS = ("store_id", "dataset_epoch", "activation_id")
ROOT = Path(__file__).resolve().parents[1]


class PhysicalProcedureFilesTests(unittest.TestCase):
    def setUp(self):
        self.f = fixtures.ProcedureTests()
        self.f.setUp()
        self.addCleanup(self.f.tearDown)

    @property
    def directory(self):
        return ProcedureObjectDirectory(self.f.path, self.f.identity).root

    def files(self):
        return {p.name for p in self.directory.iterdir() if p.name.endswith(".blob")}

    def source(self):
        original = {**fixtures.authored(), "originals": [fixtures.upload("archive", fixtures.SOURCE)],
                    "asserted_original_author": None}
        created = self.f.command("procedure.source.import", original)["result"]
        return self.f.command("procedure.source.reconcile", {"procedure_id": "review", "source_ref": created["source_ref"],
                                                               "coverage": "Fixture coverage reviewed."})["result"]

    def publish(self):
        source = self.source()
        payload = self.f.prepare_publication(source["source_ref"])
        command = self.f.request("procedure.publish", payload, command=True)
        return command, self.f.app.execute(command, fixtures.proof(command))

    def test_reviewed_discovery_migration_backfills_and_preserves_v1_reads_and_results(self):
        command, result = self.publish()
        published = result["result"]
        binding = published["binding"]
        source_ref = binding["source_ref"]
        params = {key: binding[key] for key in ("procedure_id", "source_ref", "pin")}
        self.assertEqual(self.f.store._db().execute("PRAGMA user_version").fetchone(), (4,))
        before = {name: (self.directory / name).read_bytes() for name in self.files()}
        self.f.rejected("identity_mismatch", self.f.store.install_procedure_discovery,
                        expected_store={**self.f.identity, "activation_id": str(uuid4())})
        self.f.store.install_procedure_discovery(expected_store=self.f.identity)
        self.f.store.install_procedure_discovery(expected_store=self.f.identity)
        self.f.store.install_procedures(expected_store=self.f.identity)
        self.f.store.close()
        self.f.reopen()
        self.assertEqual(self.f.store._db().execute("PRAGMA user_version").fetchone(), (5,))
        self.assertEqual({name: (self.directory / name).read_bytes() for name in self.files()}, before)
        self.assertEqual(self.f.read("procedure.publication.get", params), published)
        self.assertEqual(self.f.app.execute(command, fixtures.proof(command)), {**result, "duplicate": True})

        next_pin = self.f.prepare_publication(source_ref, version="review-v2", expected_version=2)
        self.f.command("procedure.publish", next_pin)
        with self.f.store.transaction() as tx:
            repository = tx.procedure_repository()
            self.assertTrue(repository.discovery)
            self.assertEqual(repository.publication_versions("owned", "review", source_ref["sha256"], after=None, limit=25),
                             ("review-v1", "review-v2"))
            self.assertIsNone(repository.display_metadata("owned", "review", 2))
            with self.assertRaises(sqlite3.IntegrityError):
                self.f.store._db().execute("DELETE FROM procedure_publication_index WHERE version_id='review-v1'")

    def test_unverified_publication_rolls_back_discovery_layout_and_index(self):
        _, result = self.publish()
        reference = result["result"]["binding_ref"]
        target = self.directory / (reference["sha256"] + ".blob")
        exact = target.read_bytes()
        target.unlink()
        self.f.rejected("storage_unavailable", self.f.store.install_procedure_discovery, expected_store=self.f.identity)
        database = self.f.store._db()
        self.assertEqual(database.execute("PRAGMA user_version").fetchone(), (4,))
        self.assertFalse(database.execute("SELECT 1 FROM sqlite_schema WHERE name='procedure_publication_index'").fetchone())
        self.assertFalse(database.execute("SELECT 1 FROM migration_journal WHERE version=5").fetchone())
        self.f.store.restore_procedure_objects(expected_store=self.f.identity)
        self.assertEqual(target.read_bytes(), exact)
        self.f.store.install_procedure_discovery(expected_store=self.f.identity)

    def child(self, text, *, status, content=None):
        self.f.store.close()
        result = subprocess.run([sys.executable, "-B", "-c", text, str(self.f.path)],
                                input=Snapshot.of(content).text if content is not None else "",
                                capture_output=True, text=True, cwd=ROOT,
                                env={**os.environ, "PYTHONPATH": os.pathsep.join((str(ROOT / "src"), str(ROOT / "tests")))},
                                timeout=20)
        self.assertEqual(result.returncode, status, result.stderr)

    def test_primary_object_files_cover_originals_projections_rendition_and_manifest(self):
        _, result = self.publish()
        binding = result["result"]["binding"]
        source_ref = binding["source_ref"]
        source = self.f.read("procedure.source.get", {"procedure_id": "review", "source_ref": source_ref})["source"]
        references = [source_ref, source["rendered_document_ref"], result["result"]["binding_ref"]]
        references.append(source["imported_document_refs"][0]["artifact"])
        references.append(source["instruction_refs"][0]["artifact"])
        for ref in references:
            path = self.directory / (ref["sha256"] + ".blob")
            self.assertEqual(path.stat().st_mode & 0o777, 0o400)
            self.assertEqual(path.stat().st_nlink, 1)
            self.assertEqual(path.stat().st_size, ref["byteLength"])
            self.assertEqual(sha256(path.read_bytes()), ref["sha256"])
            self.assertEqual(self.f.store._db().execute("SELECT file_name,byte_length FROM procedure_object_file WHERE sha256=?",
                                                        (ref["sha256"],)).fetchone(), (path.name, ref["byteLength"]))
        publication_table = self.f.store._db().execute("SELECT sha256 FROM procedure_manifest_file").fetchall()
        self.assertEqual(publication_table, [(binding["manifest"]["content_hash"],)])
        manifest_path = self.directory / (binding["manifest"]["content_hash"] + ".blob")
        self.assertEqual(sha256(manifest_path.read_bytes()), binding["manifest"]["content_hash"])
        self.assertFalse([file for file in self.directory.iterdir() if file.name.startswith(".")])

    def test_missing_primary_denies_normal_reads_until_exact_explicit_restore(self):
        _, result = self.publish()
        binding = result["result"]["binding"]
        params = {key: binding[key] for key in ("procedure_id", "source_ref", "pin")}
        target = self.directory / (binding["manifest"]["content_hash"] + ".blob")
        original = target.read_bytes()
        target.unlink()
        self.f.rejected("storage_unavailable", self.f.read, "procedure.publication.get", params)
        self.assertFalse(target.exists())
        self.f.store.restore_procedure_objects(expected_store=self.f.identity)
        self.assertEqual(target.read_bytes(), original)
        self.assertEqual(self.f.read("procedure.publication.get", params), result["result"])
        target.chmod(0o600)
        target.write_bytes(b"same owner, substituted bytes")
        target.chmod(0o400)
        self.f.rejected("storage_unavailable", self.f.store.restore_procedure_objects, expected_store=self.f.identity)
        self.assertEqual(target.read_bytes(), b"same owner, substituted bytes")

    def test_exception_after_staging_rolls_back_only_new_files(self):
        source = self.source()
        payload = self.f.prepare_publication(source["source_ref"])
        previous = self.files()
        with patch.object(procedure_sqlite.ProcedureRepository, "bind_manifest", side_effect=OSError("inject failure")):
            with self.assertRaises(OSError):
                self.f.command("procedure.publish", payload)
        self.assertEqual(self.files(), previous)
        self.assertEqual(self.f.store._db().execute("SELECT COUNT(*) FROM procedure_manifest_file").fetchone()[0], 0)
        self.assertEqual(self.f.store._db().execute("SELECT COUNT(*) FROM procedure_publication").fetchone()[0], 0)

    def test_restart_recovers_crash_after_physical_link_before_database_commit(self):
        source = self.source()
        prior = self.files()
        # A final file without a staging witness is outside automatic collection.
        unknown_bytes = b"separately retained unknown file"
        unknown = self.directory / (sha256(unknown_bytes) + ".blob")
        unknown.touch(mode=0o600)
        unknown.write_bytes(unknown_bytes)
        orphan = sha256(b"new staged Procedure file") + ".blob"
        self.child("""
import os, sys
from unittest.mock import patch
from process_runtime.sqlite_store import SQLiteStore
store = SQLiteStore(sys.argv[1], identity_mode='required')
link = os.link
def exit_after_link(*args, **options):
    link(*args, **options)
    os._exit(57)
with patch('process_runtime.procedure_files.os.link', side_effect=exit_after_link):
    with store.transaction() as tx:
        tx.procedure_repository().files.put(b'new staged Procedure file')
""", status=57)
        self.assertIn(orphan, self.files())
        self.assertTrue([file for file in self.directory.iterdir() if file.name.endswith(".intent")])
        self.f.reopen()
        self.assertEqual(self.files(), prior | {unknown.name})
        self.assertEqual(unknown.read_bytes(), unknown_bytes)
        self.assertEqual(self.f.read("procedure.source.get", {key: source[key] for key in ("procedure_id", "source_ref")})["source_ref"],
                         source["source_ref"])
        self.assertFalse([file for file in self.directory.iterdir() if file.name.startswith(".")])

    def test_restart_recovers_exact_publication_when_process_exits_after_commit(self):
        source = self.source()
        payload = self.f.prepare_publication(source["source_ref"])
        command = self.f.request("procedure.publish", payload, command=True, request_id="crash-after-commit")
        self.child("""
import json, os, sys
from unittest.mock import patch
from process_runtime.procedures import ProcedureApplication
from process_runtime.sqlite_store import SQLiteStore
from test_procedures import FixtureVerifier, NOW, proof, validate_fixture_manifest
store = SQLiteStore(sys.argv[1], identity_mode='required')
app = ProcedureApplication(store, verifier=FixtureVerifier(), manifest_verifier=validate_fixture_manifest, clock=lambda: NOW)
command = json.load(sys.stdin)
with patch.object(store, '_settle_procedure_files', side_effect=lambda *_: os._exit(58)):
    app.execute(command, proof(command))
""", status=58, content=command)
        before = self.files()
        self.assertTrue([file for file in self.directory.iterdir() if file.name.endswith(".intent")])
        self.f.reopen()
        duplicate = self.f.app.execute(command, fixtures.proof(command))
        self.assertTrue(duplicate["duplicate"])
        self.assertEqual(duplicate["result"]["binding"]["source_ref"], source["source_ref"])
        self.assertEqual(self.files(), before)
        self.assertEqual(self.f.store._db().execute("SELECT COUNT(*) FROM procedure_publication").fetchone()[0], 1)
        self.assertFalse([file for file in self.directory.iterdir() if file.name.startswith(".")])

    def test_identity_restore_uses_new_epoch_directory_and_preserves_previous_files(self):
        command, result = self.publish()
        first_root = self.directory
        backup = self.f.path.with_name("snapshot.db")
        with closing(sqlite3.connect(backup)) as destination:
            self.f.store._db().backup(destination)
        self.f.command("procedure.source.create", fixtures.authored("later"))
        prior = self.files()
        self.f.store.close()
        os.chmod(backup, 0o600)
        os.replace(backup, self.f.path)
        admin = SQLiteStore(self.f.path, _identity_admin=True)
        try:
            restored = admin.identity_apply(admin.identity_plan("restore"))
            self.f.identity = {key: restored[key] for key in STORE_FIELDS}
        finally:
            admin.close()
        self.f.reopen()
        self.f.rejected("storage_unavailable", self.f.app.capabilities)
        self.assertEqual({p.name for p in first_root.iterdir() if p.name.endswith(".blob")}, prior)
        self.assertFalse(self.directory.exists())
        self.f.store.restore_procedure_objects(expected_store=self.f.identity)
        self.assertNotEqual(self.directory, first_root)
        selected = {key: command["payload"][key] for key in ("procedure_id", "source_ref", "pin")}
        self.assertEqual(self.f.read("procedure.publication.get", selected), result["result"])
        self.assertEqual({p.name for p in first_root.iterdir() if p.name.endswith(".blob")}, prior)
        self.assertEqual(self.f.store._db().execute("SELECT COUNT(*) FROM procedure_revision WHERE procedure_id='later'").fetchone()[0], 0)

    def test_upgrade_of_inline_v3_preserves_exact_publication_request_and_file_refs(self):
        self.f.store.close()
        self.f.path = self.f.path.with_name("legacy-inline.db")
        legacy = SQLiteStore(self.f.path, identity_mode="required")
        try:
            with legacy.transaction() as tx:
                observed = tx.store_info("prior-procedure-owner")
            self.f.identity = {key: observed[key] for key in STORE_FIELDS}
            db = legacy._db()
            db.execute("BEGIN IMMEDIATE")
            for statement in procedure_sqlite.STATEMENTS:
                db.execute(statement)
            db.execute("INSERT INTO migration_journal VALUES (?,?)",
                       (procedure_sqlite.PROCEDURE_VERSION, procedure_sqlite.CHECKSUM))
            db.execute(f"PRAGMA user_version={procedure_sqlite.PROCEDURE_VERSION}")
            db.execute("COMMIT")
        finally:
            legacy.close()
        self.f.reopen()
        self.assertFalse(self.directory.exists())

        def preceding_owner(tx, body, request, evidence):
            # Seed the exact predecessor storage format through its existing
            # authoritative transaction operations before testing the upgrade.
            authority = self.f.verifier.verify(envelope=evidence, command=request, now_ms=fixtures.NOW)
            return authority, tx.procedure_repository()

        with patch.object(self.f.app, "_admit", side_effect=preceding_owner):
            original, result = self.publish()
        self.assertFalse(self.directory.exists())
        self.f.rejected("not_ready", self.f.command, "procedure.source.create", fixtures.authored("new"))
        self.f.store.install_procedures(expected_store=self.f.identity)
        self.f.store.close()
        self.f.reopen()
        self.assertEqual(self.f.app.execute(original, fixtures.proof(original)), {**result, "duplicate": True})
        binding = result["result"]["binding"]
        lookup = {key: binding[key] for key in ("procedure_id", "source_ref", "pin")}
        self.assertEqual(self.f.read("procedure.publication.get", lookup), result["result"])
        self.assertIn(binding["manifest"]["content_hash"] + ".blob", self.files())

    def test_offline_install_cli_requires_exact_existing_owner(self):
        parent = self.f.path.parent
        selected = parent / "expected-store.json"
        absent = parent / "absent.db"
        selected.touch(mode=0o600)
        selected.write_text(Snapshot.of(self.f.identity).text)
        args = [sys.executable, "-B", "-m", "process_runtime.identity_cli"]
        environment = {**os.environ, "PYTHONPATH": str(ROOT / "src")}

        def install(path):
            return subprocess.run([*args, "--database", str(path), "procedure-install", "--expected-store", str(selected)],
                                  env=environment, capture_output=True, text=True, timeout=20)

        self.assertEqual(install(absent).returncode, 1)
        self.assertFalse(absent.exists())
        database = parent / "owner.db"
        owner = SQLiteStore(database, identity_mode="required")
        with owner.transaction() as tx:
            info = tx.store_info("procedure-cli-test")
        owner.close()
        exact = {key: info[key] for key in STORE_FIELDS}
        selected.write_text(Snapshot.of({**exact, "activation_id": str(uuid4())}).text)
        self.assertEqual(install(database).returncode, 1)
        self.assertFalse(ProcedureObjectDirectory(database, exact).root.exists())
        selected.write_text(Snapshot.of(exact).text)
        result = install(database)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["store"], exact)
        self.assertTrue(ProcedureObjectDirectory(database, exact).root.is_dir())

    def test_alternate_artifact_input_cannot_substitute_for_verified_manifests(self):
        source = self.source()
        base_compile = fixtures.compile_draft
        base_runtime = self.f.runtime_command

        def extra_input(draft):
            draft["inputs"]["alternate"] = {"kind": "artifact"}
            draft["steps"][0]["inputs"]["alternate"] = {"kind": "artifact"}
            draft["steps"][0]["bindings"]["alternate"] = {"source": "run_input", "name": "alternate"}
            return draft

        def compile_with_extra(draft):
            return base_compile(extra_input(draft))

        def runtime_with_extra(operation, payload, version=None):
            if operation == "process.draft.put":
                extra_input(payload["draft"])
                payload["provenance"]["content_hash"] = Snapshot.of(payload["draft"]).digest
            return base_runtime(operation, payload, version)

        with (patch.object(fixtures, "compile_draft", side_effect=compile_with_extra),
              patch.object(self.f, "runtime_command", side_effect=runtime_with_extra)):
            payload = self.f.prepare_publication(source["source_ref"])
        with self.f.store.transaction() as tx:
            record = tx.get(fixtures.RecordKind.PROCESS_DEFINITION, payload["pin"]["process_id"]).value.value
            payload["draft_sha256"] = Snapshot.of(record["draft"]).digest
        self.f.rejected("incompatible_version", self.f.command, "procedure.publish", payload)
        self.f.app.manifest_verifier = lambda **args: {**fixtures.validate_fixture_manifest(**args), "manifest_input": "manifest"}
        self.f.rejected("incompatible_version", self.f.command, "procedure.publish", {**payload, "manifest_input": "alternate"})
        self.assertEqual(self.f.command("procedure.publish", payload)["result"]["binding"]["manifest_input"], "manifest")
