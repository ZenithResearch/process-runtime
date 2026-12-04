"""Disposable Procedure owner, SDK, and legacy Runtime compatibility checks."""
import base64
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sqlite3
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch
import uuid

from process_runtime import procedure_profile, store_identity
from process_runtime.application import Runtime
from process_runtime.compiler import compile_draft
from process_runtime.domain import DomainError, Snapshot, sha256
from process_runtime.http_api import make_server
from process_runtime.ports import RecordKind, VerifiedAuthority
from process_runtime.procedure_profile import MANIFEST, profile
from process_runtime.procedure_sqlite import ProcedureRepository
from process_runtime.procedures import PROCEDURE_OPCODES, ProcedureApplication
from process_runtime.sqlite_store import SCHEMA_CHECKSUM, SQLiteStore
from process_runtime_client.client import RuntimeClientError, command_envelope
from process_runtime_client.procedure import ProcedureClient
from process_runtime_client.procedure_contract import resource_for
from test_application import TestVerifier, draft


NOW = 1000
SOURCE = b"# Original review record\r\nExact bytes.\x00\xf0\x9f\x91\x8b\n"
WIRE = Path(__file__).parent / "fixtures/process-publication/personal-review.draft.json"


def upload(name, raw):
    return {"name": name, "media_type": "text/plain", "content_base64": base64.b64encode(raw).decode()}


def authored(procedure_id="review"):
    return {"procedure_id": procedure_id, "semantic_content": {
        "id": f"urn:test:personal-review:{procedure_id}", "version": "authored-v1",
        "applicability": ["urn:test:notes"], "inputSchema": {"type": "object"},
        "outcomes": True, "schemaDialect": "https://json-schema.org/draft/2020-12/schema",
        "rules": ["Capture the retained notes.", "Confirm the reviewed decision."],
        "actions": [{"operation": "urn:test:review", "meaning": "Review the retained notes."}],
    }, "instructions": [{**upload("read-notes", b"Preserve the original observations."), "role": "reviewer",
                         "step_ids": ["capture"], "resource_requirements": ["notes.source"]}]}


def proof(value, subject="operator"):
    return Snapshot.of({"subject": subject, "resource": resource_for(value), "digest": Snapshot.of(value).digest,
                        "nonce": uuid.uuid4().hex[:24]}).text.encode()


class FixtureVerifier:
    """Signed-channel stand-in with fixture scopes. Never used by the live receiver."""
    subjects = {"operator": {"owned", "other"}, "viewer": {"owned"}, "unauthorized": set()}
    revoked = False

    def verify(self, *, envelope, command, now_ms):
        body, claims = command.value, json.loads(envelope)
        subject = claims["subject"]
        if self.revoked or body["namespace"] not in self.subjects[subject] or (
                subject == "viewer" and body["schema"] != "procedure.query.v1"):
            raise DomainError("forbidden", "Fixture scope denies the operation")
        return VerifiedAuthority(subject, "key-fixture", "runtime://receiver-local", body["operation"], claims["resource"],
                                 claims["digest"], NOW, NOW + 60000, "1" * 32, PROCEDURE_OPCODES[body["operation"]],
                                 claims["nonce"], "a" * 64, "production_verified")


def validate_fixture_manifest(*, raw, source, source_ref, compiled, pin):
    manifest = json.loads(raw)
    if manifest != {"fixture_version": 1, "source_ref": source_ref, "pin": pin, "step_ids": ["capture"]}:
        raise DomainError("incompatible_version", "Fixture manifest does not bind the exact source and executable pin")
    return {"schema_ref": {"id": "urn:test:fixture-manifest", "sha256": "b" * 64}, "step_ids": ("capture",)}


class ProcedureTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.path = Path(self.root.name) / "runtime.db"
        self.verifier = FixtureVerifier()
        self.reopen()
        with self.store.transaction() as tx:
            observed = tx.store_info("test")
        self.identity = {name: observed[name] for name in ("store_id", "dataset_epoch", "activation_id")}
        self.store.install_procedures(expected_store=self.identity)

    def tearDown(self):
        self.store.close()
        self.root.cleanup()

    def reopen(self):
        self.store = SQLiteStore(self.path, identity_mode="required")
        self.runtime = Runtime(self.store, verifier=TestVerifier(), environment="test", allow_local_dev_untrusted=True,
                               clock=lambda: NOW)
        self.app = ProcedureApplication(self.store, verifier=self.verifier, manifest_verifier=validate_fixture_manifest,
                                        clock=lambda: NOW)

    def request(self, operation, payload, *, namespace="owned", command=False, request_id=None):
        return {"schema": "procedure.command.v1" if command else "procedure.query.v1", "operation": operation,
                "request_id": request_id or str(uuid.uuid4()), "expected_store": self.identity,
                "namespace": namespace, "payload": payload}

    def command(self, operation, payload, **options):
        value = self.request(operation, payload, command=True, **options)
        return self.app.execute(value, proof(value))

    def read(self, operation, payload, *, subject="operator", **options):
        value = self.request(operation, payload, **options)
        return self.app.query(value, proof(value, subject))["data"]

    def rejected(self, code, call, *args, **kwargs):
        with self.assertRaises(DomainError) as error:
            call(*args, **kwargs)
        self.assertEqual(error.exception.code, code)

    def runtime_command(self, operation, payload, version=None):
        return self.runtime.execute(command_envelope(operation, request_id=str(uuid.uuid4()), expected_version=version, payload=payload))

    def prepare_publication(self, source_ref, *, bind_manifest=True, version="review-v1", expected_version=1):
        executable = json.loads(WIRE.read_bytes())
        executable["inputs"]["manifest"] = {"kind": "artifact"}
        if bind_manifest:
            step = executable["steps"][0]
            step["inputs"]["manifest"] = {"kind": "artifact"}
            step["bindings"]["manifest"] = {"source": "run_input", "name": "manifest"}
        definition_hash = Snapshot.of(executable).digest
        if expected_version == 1:
            self.runtime_command("process.draft.put", {"draft": executable, "provenance": {
                "source_id": "test", "media_type": "application/json", "content_hash": definition_hash,
                "parser": "explicit-json-v1", "uncertainties": [],
            }})
        pin = {"process_id": executable["process_id"], "process_version": version,
               "compilation_hash": compile_draft(executable).compilation_hash}
        raw = Snapshot.of({"fixture_version": 1, "source_ref": source_ref, "pin": pin, "step_ids": ["capture"]}).text.encode()
        manifest = self.artifact(raw)
        return {"procedure_id": "review", "source_ref": source_ref, "pin": pin, "draft_revision": 1,
                "expected_process_version": expected_version, "draft_sha256": definition_hash,
                "manifest": manifest, "manifest_input": "manifest"}

    def artifact(self, raw, media_type=MANIFEST):
        ref = {"content_hash": sha256(raw), "media_type": media_type, "byte_length": len(raw)}
        self.runtime_command("artifact.put", {"artifact": ref, "content_base64": base64.b64encode(raw).decode()})
        return ref

    def test_import_originals_and_instruction_only_revision_round_trip_after_restart(self):
        location = {"repository": "urn:test:archived-repository", "revision": "frozen", "path": "records/original.txt"}
        value = {**authored(), "originals": [{**upload("archive", SOURCE), "origin": location}],
                 "asserted_original_author": "urn:test:archived-author"}
        first = self.command("procedure.source.import", value)["result"]
        self.assertEqual(first["reconciliation"], "unreconciled")
        source = self.read("procedure.source.get", {"procedure_id": "review", "source_ref": first["source_ref"]})
        self.assertEqual(source["source"]["provenance"]["authenticated_submitter"], "operator")
        self.assertEqual(source["source"]["provenance"]["asserted_original_author"], "urn:test:archived-author")
        self.assertEqual(source["source"]["semantic_content"], value["semantic_content"])
        self.assertEqual(source["jsonld"]["@type"], ["zn:Artifact"])
        self.assertEqual(source["jsonld"]["@id"], first["source_ref"]["revisionId"])
        self.assertEqual(source["jsonld"]["dcterms:subject"], {"@id": first["source_ref"]["id"]})
        original = source["source"]["imported_document_refs"][0]["artifact"]
        self.assertEqual(source["source"]["imported_document_refs"][0]["origin"], location)
        self.assertEqual(source["jsonld"]["dcterms:source"], [{"@id": original["revisionId"]}])
        self.assertEqual(source["jsonld"]["pr:assertedOriginalLocation"][0]["pr:sourceRevision"], "frozen")
        saved = self.read("procedure.file.get", {"procedure_id": "review", "source_ref": first["source_ref"], "artifact": original})
        self.assertEqual(base64.b64decode(saved["content_base64"]), SOURCE)
        reviewed = self.command("procedure.source.reconcile", {"procedure_id": "review", "source_ref": first["source_ref"],
                                                               "coverage": "Exact source and audited rules associated."})["result"]
        changed = authored()
        changed["instructions"][0]["content_base64"] = base64.b64encode(b"Retain revised instructions.").decode()
        revision = self.command("procedure.source.revise", {**changed, "source_ref": reviewed["source_ref"]})["result"]
        self.assertNotEqual(revision["source_ref"]["sha256"], reviewed["source_ref"]["sha256"])
        self.assertEqual(revision["reconciliation"], "unreconciled")
        self.store.close()
        self.reopen()
        old = self.read("procedure.source.get", {"procedure_id": "review", "source_ref": first["source_ref"]})
        self.assertEqual(old, source)
        current = self.read("procedure.source.get", {"procedure_id": "review", "source_ref": revision["source_ref"]})
        self.assertEqual(current["jsonld"]["prov:wasRevisionOf"], {"@id": reviewed["source_ref"]["revisionId"]})
        self.assertEqual(current["source"]["imported_document_refs"][0]["artifact"], original)

    def test_invalid_closure_wrong_scope_and_cursor_isolation(self):
        invalid = authored()
        invalid["semantic_content"]["inputSchema"] = {"$ref": "https://example.invalid/definitions"}
        self.rejected("malformed_request", self.command, "procedure.source.create", invalid)
        original = {**upload("archive", SOURCE), "origin": {"repository": "urn:test:archive", "revision": "frozen", "path": "../outside"}}
        self.rejected("malformed_request", self.command, "procedure.source.import",
                      {**authored(), "originals": [original], "asserted_original_author": None})
        first = self.command("procedure.source.create", authored())["result"]
        self.command("procedure.source.create", authored("second"))
        args = {"cursor": None, "limit": 1}
        page = self.read("procedure.source.catalog", args)
        self.assertIsNotNone(page["next_cursor"])
        self.command("procedure.source.create", authored("other"), namespace="other")
        next_args = {**args, "cursor": page["next_cursor"]}
        self.assertEqual(self.read("procedure.source.catalog", next_args)["rows"][0]["procedure_id"], "second")
        self.rejected("cursor_stale", self.read, "procedure.source.catalog", next_args, subject="viewer")
        self.rejected("cursor_stale", self.read, "procedure.source.catalog", next_args, namespace="other")
        self.rejected("forbidden", self.read, "procedure.source.catalog", args, subject="unauthorized")
        wrong_ref = {**first["source_ref"], "sha256": "0" * 64}
        target = {"procedure_id": "review", "source_ref": first["source_ref"]}
        self.rejected("not_found", self.read, "procedure.source.get", {**target, "source_ref": wrong_ref})
        self.rejected("not_found", self.read, "procedure.source.get", target, namespace="other")
        self.rejected("malformed_request", self.read, "procedure.source.get",
                      {**target, "source_ref": {**first["source_ref"], "mediaType": "text/plain"}})
        self.command("procedure.source.create", authored("third"))
        self.rejected("cursor_stale", self.read, "procedure.source.catalog", next_args)
        wrong_activation = self.request("procedure.source.get", target)
        wrong_activation["expected_store"] = {**self.identity, "activation_id": str(uuid.uuid4())}
        self.rejected("identity_mismatch", self.app.query, wrong_activation, proof(wrong_activation))

    def test_publication_atomic_retry_manifest_and_run_bindings(self):
        row = self.command("procedure.source.create", authored())["result"]
        payload = self.prepare_publication(row["source_ref"])
        draft_hash = payload["draft_sha256"]
        version_id = payload["pin"]["process_version"]
        exact = self.request("procedure.publish", payload, command=True)
        before = self.store.event_high_watermark()
        for field, value in (("draft_sha256", "0" * 64), ("manifest_input", "missing")):
            self.rejected("incompatible_version", self.command, "procedure.publish", {**payload, field: value})
        files = self.store._db().execute("SELECT COUNT(*) FROM procedure_file").fetchone()[0]
        with patch.object(ProcedureRepository, "bind_publication", side_effect=OSError("interrupted publication")):
            with self.assertRaises(OSError):
                self.app.execute(exact, proof(exact))
        self.assertIsNone(self.store.get(RecordKind.PROCESS_VERSION, version_id))
        self.assertEqual(self.store._db().execute("SELECT COUNT(*) FROM procedure_file").fetchone()[0], files)
        self.assertEqual(self.store.event_high_watermark(), before)
        result = self.app.execute(exact, proof(exact))
        self.assertEqual(result["result"]["binding"]["draft_sha256"], draft_hash)
        self.assertEqual(self.store.event_high_watermark(), before + 1)
        self.store.close()
        self.reopen()
        self.assertEqual(self.app.execute(exact, proof(exact)), {**result, "duplicate": True})
        self.assertEqual(self.store.event_high_watermark(), before + 1)
        fetched = self.read("procedure.publication.get", {key: payload[key] for key in ("procedure_id", "source_ref", "pin")})
        self.assertEqual(fetched, result["result"])
        self.assertEqual(fetched["jsonld"]["dcterms:source"], {"@id": row["source_ref"]["revisionId"]})
        other_manifest = self.artifact(b'{"different":"retained manifest"}')
        run = {"run_id": "selected-case-run", "pin": payload["pin"], "inputs": {"notes": "Reviewed", "manifest": other_manifest}}
        self.rejected("incompatible_version", self.runtime_command, "run.create", run)
        run["inputs"]["manifest"] = payload["manifest"]
        self.assertEqual(self.runtime_command("run.create", run)["result"]["pin"], payload["pin"])
        altered = {**exact, "payload": {**payload, "expected_process_version": 2}}
        self.rejected("idempotency_conflict", self.app.execute, altered, proof(altered))
        self.verifier.revoked = True
        self.rejected("forbidden", self.app.execute, exact, proof(exact))

    def test_manifest_verification_and_unreconciled_import_fail_closed(self):
        first = self.command("procedure.source.import", {**authored(), "originals": [upload("archive", SOURCE)],
                                                        "asserted_original_author": None})["result"]
        selected = self.prepare_publication(first["source_ref"], bind_manifest=False)
        self.rejected("not_ready", self.command, "procedure.publish", selected)
        reviewed = self.command("procedure.source.reconcile", {"procedure_id": "review", "source_ref": first["source_ref"],
                                                               "coverage": "Review completed."})["result"]
        selected["source_ref"] = reviewed["source_ref"]
        manifest = {"fixture_version": 1, "source_ref": reviewed["source_ref"], "pin": selected["pin"], "step_ids": ["capture"]}
        selected["manifest"] = self.artifact(Snapshot.of(manifest).text.encode())
        self.rejected("incompatible_version", self.command, "procedure.publish", selected)
        self.assertIsNone(self.store.get(RecordKind.PROCESS_VERSION, "review-v1"))
        self.app.manifest_verifier = None
        self.rejected("not_ready", self.command, "procedure.publish", selected)

    def test_instruction_only_change_retains_old_publication_and_rebinds_same_compilation(self):
        original = self.command("procedure.source.create", authored())["result"]
        published = self.prepare_publication(original["source_ref"])
        first = self.command("procedure.publish", published)["result"]
        changed = authored()
        changed["instructions"][0]["content_base64"] = base64.b64encode(b"New review instructions.").decode()
        updated = self.command("procedure.source.revise", {**changed, "source_ref": original["source_ref"]})["result"]
        second = self.prepare_publication(updated["source_ref"], version="review-v2", expected_version=2)
        self.assertEqual(second["pin"]["compilation_hash"], published["pin"]["compilation_hash"])
        revised = self.command("procedure.publish", second)["result"]
        self.assertNotEqual(revised["binding"]["source_ref"], first["binding"]["source_ref"])
        self.assertNotEqual(revised["binding"]["manifest"], first["binding"]["manifest"])
        exact = {key: published[key] for key in ("procedure_id", "source_ref", "pin")}
        self.assertEqual(self.read("procedure.publication.get", exact), first)
        self.rejected("not_found", self.read, "procedure.publication.get", {**exact, "source_ref": updated["source_ref"]})

    def test_publication_rejects_missing_instruction_resource_requirements(self):
        payload = authored()
        payload["instructions"][0]["resource_requirements"] = ["required.but.undeclared"]
        source = self.command("procedure.source.create", payload)["result"]
        proposed = self.prepare_publication(source["source_ref"])
        self.rejected("incompatible_version", self.command, "procedure.publish", proposed)
        self.assertIsNone(self.store.get(RecordKind.PROCESS_VERSION, "review-v1"))

    def test_competing_source_writers_and_revocation_leave_one_committed_revision(self):
        first = self.command("procedure.source.create", authored())["result"]
        body = {**authored(), "source_ref": first["source_ref"]}
        def revise():
            try:
                return self.command("procedure.source.revise", body)["result"]["source_version"]
            except DomainError as error:
                return error.code
        with ThreadPoolExecutor(2) as workers:
            self.assertCountEqual(workers.map(lambda _: revise(), range(2)), [2, "version_conflict"])
        page = self.read("procedure.source.history", {"procedure_id": "review", "cursor": None, "limit": 10})
        self.assertEqual([row["source_version"] for row in page["rows"]], [1, 2])
        current = page["rows"][-1]["source_ref"]
        real = self.verifier.verify
        def revoke_after_admission(**args):
            call = real(**args)
            self.verifier.revoked = True
            return call
        with patch.object(self.verifier, "verify", side_effect=revoke_after_admission):
            self.rejected("forbidden", self.command, "procedure.source.revise", {**body, "source_ref": current})
        self.verifier.revoked = False
        after = self.read("procedure.source.history", {"procedure_id": "review", "cursor": None, "limit": 10})
        self.assertEqual(after, page)

    def test_wire_sdk_and_legacy_checksum_survive_optional_installation(self):
        self.assertEqual(self.store._db().execute("SELECT checksum FROM migration_journal WHERE version=1").fetchone()[0], SCHEMA_CHECKSUM)
        server = make_server(self.runtime, procedures=self.app)
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            client = ProcedureClient(f"http://127.0.0.1:{server.server_port}", authority=proof)
            self.assertEqual(client.capabilities()["profile_sha256"], profile()[1]["sha256"])
            command = self.request("procedure.source.create", authored(), command=True)
            row = client.execute(command)["result"]
            read = self.request("procedure.source.get", {"procedure_id": "review", "source_ref": row["source_ref"]})
            self.assertEqual(client.query(read)["data"]["source_ref"], row["source_ref"])
            with self.assertRaises(RuntimeClientError) as rejected:
                client.query({**read, "namespace": "other"})
            self.assertEqual(rejected.exception.code, "not_found")
        finally:
            server.shutdown()
            server.server_close()
            worker.join()

    def test_old_store_opens_without_procedure_tables_and_retains_v1_execution(self):
        path = Path(self.root.name) / "existing.db"
        store = SQLiteStore(path)
        try:
            with store.transaction() as tx:
                self.assertIsNone(tx.procedure_repository())
            self.rejected("identity_required", store.install_procedures, expected_store=self.identity)
            runtime = Runtime(store, verifier=TestVerifier(), environment="test", allow_local_dev_untrusted=True,
                              clock=lambda: NOW)
            data = draft()
            runtime.execute(command_envelope("process.draft.put", request_id="legacy-draft", expected_version=None,
                            payload={"draft": data, "provenance": {"source_id": "legacy", "media_type": "application/json",
                                     "content_hash": Snapshot.of(data).digest, "parser": "explicit-json-v1", "uncertainties": []}}))
            result = runtime.execute(command_envelope("process.publish", request_id="legacy-publish", expected_version=1,
                                     payload={"process_id": data["process_id"], "draft_revision": 1, "version_id": "existing-v1"}))
            self.assertEqual(result["result"]["pin"]["process_version"], "existing-v1")
            self.assertEqual(store._db().execute("PRAGMA user_version").fetchone()[0], 1)
        finally:
            store.close()

    def test_backup_includes_exact_file_inventory_and_retained_publication_results(self):
        row = self.command("procedure.source.create", authored())["result"]
        payload = self.prepare_publication(row["source_ref"])
        result = self.command("procedure.publish", payload, request_id="published")
        backup = Path(self.root.name) / "owner-backup.db"
        target = sqlite3.connect(backup)
        try:
            self.store._db().backup(target)
            self.assertEqual(target.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            self.assertEqual(target.execute("SELECT COUNT(*) FROM procedure_publication").fetchone()[0], 1)
            self.assertEqual(Snapshot(target.execute("SELECT response FROM request_results WHERE request_id='published'").fetchone()[0]).value,
                             result)
            self.assertGreaterEqual(target.execute("SELECT COUNT(*) FROM procedure_file").fetchone()[0], 4)
        finally:
            target.close()


class ProcedureV1ProfileTests(unittest.TestCase):
    def test_historical_source_and_publication_keep_their_exact_file_bytes(self):
        # Capture taken with the original 53743a4 Procedure owner and these inputs.
        store_id = "10000000-0000-4000-8000-000000000001"
        metadata = {
            "schema": store_identity.METADATA_SCHEMA,
            "service": store_identity.SERVICE,
            "store_id": store_id,
            "dataset_epoch": "10000000-0000-4000-8000-000000000002",
            "activation_id": "10000000-0000-4000-8000-000000000003",
            "created_at": "2026-01-01T00:00:00+00:00",
            "iri_namespace": f"urn:zenith:runtime-store:{store_id}:",
        }
        fixture = ProcedureTests()
        with patch.object(store_identity, "new_metadata", return_value=metadata):
            fixture.setUp()
        self.addCleanup(fixture.tearDown)
        location = {"repository": "urn:test:archived-repository", "revision": "frozen",
                    "path": "records/original.txt"}
        imported = fixture.command("procedure.source.import", {
            **authored(), "originals": [{**upload("archive", SOURCE), "origin": location}],
            "asserted_original_author": "urn:test:archived-author",
        })["result"]
        reconciled = fixture.command("procedure.source.reconcile", {
            "procedure_id": "review", "source_ref": imported["source_ref"],
            "coverage": "Exact source and audited rules associated.",
        })["result"]
        payload = fixture.prepare_publication(reconciled["source_ref"])
        published = fixture.command("procedure.publish", payload)["result"]

        fixture.store.close()
        fixture.reopen()
        selection = {key: payload[key] for key in ("procedure_id", "source_ref")}
        source = fixture.read("procedure.source.get", selection)
        publication = fixture.read("procedure.publication.get", {**selection, "pin": payload["pin"]})
        self.assertEqual(publication, published)
        self.assertEqual(source["source"]["definition_set_ref"]["sha256"],
                         "f16deac0b0c072e5fea5b2dd1bd3eb85533fcecb261c4371cf2840ac237973e8")

        golden = Path(__file__).parent / "fixtures/procedure-v1"
        directory = Path(f"{fixture.path}.procedure-objects-{fixture.identity['dataset_epoch']}")
        for name, ref, projection in (
                ("source", source["source_ref"], source["jsonld"]),
                ("publication", publication["binding_ref"], publication["jsonld"])):
            with self.subTest(projection=name):
                retained = (golden / f"{name}.jsonld").read_bytes()
                self.assertEqual((directory / f"{ref['sha256']}.blob").read_bytes(), retained)
                self.assertEqual(json.loads(retained), projection)
                self.assertEqual(ref["sha256"], sha256(retained))
                self.assertEqual(ref["byteLength"], len(retained))

    def test_v1_profile_denies_edited_wire_bytes_or_effective_schema(self):
        for field, replacement in (
                ("WIRE_SCHEMA_BYTES", procedure_profile.WIRE_SCHEMA_BYTES + b"\n"),
                ("SCHEMA", {**procedure_profile.SCHEMA, "description": "An unintended change."})):
            with self.subTest(field=field), patch.object(procedure_profile, field, replacement):
                with self.assertRaises(DomainError) as rejected:
                    profile()
                self.assertEqual(rejected.exception.code, "storage_unavailable")

    def test_v1_profile_denies_edited_normalized_or_projection_files(self):
        filenames = ("zenith-v0.1.0/schemas/request.schema.json", "procedure-profile-v1.jsonld")
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            for name in filenames:
                path = directory / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(procedure_profile.RESOURCES.joinpath(*Path(name).parts).read_bytes())
            with patch.object(procedure_profile, "RESOURCES", directory):
                self.assertEqual(profile()[1]["sha256"],
                                 "f16deac0b0c072e5fea5b2dd1bd3eb85533fcecb261c4371cf2840ac237973e8")
                for name in filenames:
                    with self.subTest(resource=name):
                        path = directory / name
                        exact = path.read_bytes()
                        path.write_bytes(exact + b"\n")
                        with self.assertRaises(DomainError) as rejected:
                            profile()
                        self.assertEqual(rejected.exception.code, "storage_unavailable")
                        path.write_bytes(exact)
