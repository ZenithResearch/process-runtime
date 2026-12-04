"""Disposable Procedure v2 owner, transport and retained v1 compatibility tests."""
import base64
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
from threading import Thread
import unittest
from uuid import uuid4

from process_runtime.authority import (DEFAULT_AUDIENCE, PROCEDURE_V2_OPCODES, OwnerRuntimeStore,
                                       PermissionRule, ReceiverPolicy, operation_name)
from process_runtime.domain import DomainError, Snapshot
from process_runtime.http_api import make_server
from process_runtime.ports import VerifiedAuthority
from process_runtime.procedures import ProcedureApplication
from process_runtime.sqlite_store import SQLiteStore
from process_runtime_client.client import RuntimeClientError
from process_runtime_client.procedure import ProcedureClient
from process_runtime_client.procedure_contract import resource_for
from process_runtime_client.procedure_v2 import ProcedureV2Client
import test_procedures as fixtures


class FixtureV2Verifier:
    """Exercise signed-request bindings through the owner without claiming native issuance."""

    def verify(self, *, envelope, command, now_ms):
        body, claims = command.value, json.loads(envelope)
        if body["schema"] in ("procedure.command.v1", "procedure.query.v1"):
            return fixtures.FixtureVerifier().verify(envelope=envelope, command=command, now_ms=now_ms)
        if claims["subject"] not in ("operator", "viewer") or (
                claims["subject"] == "viewer" and body["schema"] != "procedure.query.v2"):
            raise DomainError("forbidden", "Fixture scope denies the operation")
        return VerifiedAuthority(claims["subject"], "key-fixture", "runtime://receiver-local", body["operation"],
                                 claims["resource"], claims["digest"], claims["issued"], claims["issued"] + 60_000,
                                 "2" * 32, claims["opcode"], claims["nonce"], "a" * 64, "production_verified")


class ProcedureV2Tests(unittest.TestCase):
    def setUp(self):
        self.f = fixtures.ProcedureTests()
        self.f.setUp()
        self.addCleanup(self.f.tearDown)
        self.now = fixtures.NOW
        self.app = self.new_application()

    def new_application(self, *, enable=True):
        return ProcedureApplication(self.f.store, verifier=FixtureV2Verifier(), enable_v2=enable,
                                    clock=lambda: self.now)

    def install(self):
        self.f.store.install_procedure_discovery(expected_store=self.f.identity)

    def request(self, operation, payload, *, command=False, namespace="owned"):
        return {**self.f.request(operation, payload, command=command, namespace=namespace),
                "schema": "procedure.command.v2" if command else "procedure.query.v2"}

    def proof(self, body, *, subject="operator", opcode=None):
        return Snapshot.of({
            "subject": subject, "resource": resource_for(body), "digest": Snapshot.of(body).digest,
            "nonce": uuid4().hex[:24], "issued": self.now,
            "opcode": PROCEDURE_V2_OPCODES[body["operation"]] if opcode is None else opcode,
        }).text.encode()

    def execute(self, command):
        return self.app.execute(command, self.proof(command), wire_version=2)

    def query(self, operation, payload, *, subject="operator", namespace="owned"):
        body = self.request(operation, payload, namespace=namespace)
        return self.app.query(body, self.proof(body, subject=subject), wire_version=2)["data"]

    def imported(self):
        original = {"repository": "urn:test:archive", "revision": "frozen", "path": "original.txt"}
        request = self.request("procedure.source.import", {
            **fixtures.authored(), "display_metadata": {"title": "Review record", "summary": "Archive review."},
            "originals": [{**fixtures.upload("old", b"Original"), "origin": original},
                          fixtures.upload("keep", b"Instructions from the archive.")],
            "asserted_original_author": "urn:test:original-author",
        }, command=True)
        return request, self.execute(request)

    def reconcile(self, source_ref):
        return self.f.command("procedure.source.reconcile", {
            "procedure_id": "review", "source_ref": source_ref, "coverage": "Original and normative rules reviewed.",
        })["result"]["source_ref"]

    def read_source(self, source_ref):
        return self.f.read("procedure.source.get", {"procedure_id": "review", "source_ref": source_ref})["source"]

    def test_v2_routes_require_reviewed_layout_and_version_specific_admission(self):
        catalog = self.request("procedure.source.catalog", {"cursor": None, "limit": 5})
        self.f.rejected("not_ready", self.app.query, catalog, self.proof(catalog), wire_version=2)
        self.install()
        self.f.rejected("not_ready", self.new_application(enable=False).capabilities, wire_version=2)
        self.f.rejected("forbidden", self.app.query, catalog, self.proof(catalog, opcode=0x78), wire_version=2)
        self.f.rejected("malformed_request", self.app.query, catalog, self.proof(catalog))
        server = make_server(self.f.runtime, procedures=self.app)
        worker = Thread(target=server.serve_forever)
        worker.start()
        try:
            endpoint = f"http://127.0.0.1:{server.server_port}"
            client = ProcedureV2Client(endpoint)
            legacy = ProcedureClient(endpoint)
            self.assertEqual(client.capabilities()["commands"], list(PROCEDURE_V2_OPCODES)[:3])
            self.assertEqual(legacy.capabilities()["schema"], "procedure.capabilities.v1")
            command = self.request("procedure.source.create", {
                **fixtures.authored(), "display_metadata": {"title": "Review record"},
            }, command=True)
            created = client.execute(command, self.proof(command))
            self.assertEqual(client.query(catalog, self.proof(catalog))["data"]["rows"], [created["result"]])
            self.assertEqual(client.execute(command, self.proof(command)), {**created, "duplicate": True})
            with self.assertRaises(RuntimeClientError) as rejected:
                legacy.query(catalog, self.proof(catalog))
            self.assertEqual(rejected.exception.code, "incompatible_version")
            read = self.f.request("procedure.source.get", {
                "procedure_id": "review", "source_ref": created["result"]["source_ref"],
            })
            self.assertEqual(legacy.query(read, fixtures.proof(read))["data"]["source"]["schema"], "procedure.source.v1")
            self.assertIsNone(self.app.manifest_verifier)
        finally:
            server.shutdown()
            server.server_close()
            worker.join()

    def test_replacement_retains_prior_bytes_and_carried_metadata_on_v1_revisions(self):
        self.install()
        _, result = self.imported()
        imported_ref = result["result"]["source_ref"]
        reviewed_ref = self.reconcile(imported_ref)
        before = self.read_source(reviewed_ref)
        old, kept = before["imported_document_refs"]
        payload = {
            **fixtures.authored(), "source_ref": reviewed_ref, "display_metadata": None,
            "originals": {"choice": "replace", "entries": [
                {"action": "retain", "name": "keep", "artifact": kept["artifact"]},
                {"action": "upload", **fixtures.upload("new", b"Revised original")},
            ], "asserted_original_author": "urn:test:revised-author"},
        }
        wrong = {**payload, "originals": {**payload["originals"], "entries": [
            {"action": "retain", "name": "keep", "artifact": old["artifact"]}]}}
        self.f.rejected("not_found", self.execute, self.request("procedure.source.revise", wrong, command=True))
        revision = self.execute(self.request("procedure.source.revise", payload, command=True))["result"]
        self.f.rejected("version_conflict", self.execute, self.request("procedure.source.revise", payload, command=True))
        self.assertEqual(revision["display_metadata"], result["result"]["display_metadata"])
        self.assertEqual(revision["source_ref"]["id"], reviewed_ref["id"])
        self.assertEqual(revision["reconciliation"], "unreconciled")
        revised = self.read_source(revision["source_ref"])
        self.assertEqual(revised["previous_source_ref"], reviewed_ref)
        self.assertEqual(revised["provenance"]["asserted_original_author"], "urn:test:revised-author")
        self.assertEqual(revised["imported_document_refs"][0], kept)
        self.assertEqual(self.read_source(reviewed_ref), before)
        for ref, original, expected in ((reviewed_ref, old, b"Original"),
                                        (revision["source_ref"], revised["imported_document_refs"][1], b"Revised original")):
            read = self.f.read("procedure.file.get", {
                "procedure_id": "review", "source_ref": ref, "artifact": original["artifact"],
            })
            self.assertEqual(base64.b64decode(read["content_base64"]), expected)
        current_ref = self.reconcile(revision["source_ref"])
        page = self.query("procedure.source.catalog", {"cursor": None, "limit": 5})["rows"]
        self.assertEqual(page[0]["source_ref"], current_ref)
        self.assertEqual(page[0]["display_metadata"], result["result"]["display_metadata"])

    def test_current_result_lookup_is_pure_and_bound_to_exact_original_subject_scope_and_digest(self):
        self.install()
        command, committed = self.imported()
        recovery = {"procedure_id": "review", "original_operation": command["operation"], "original_wire_version": 2,
                    "original_request_id": command["request_id"], "original_request_digest": Snapshot.of(command).digest}
        expired_proof = self.proof(command)
        self.now += 60_001
        self.f.rejected("unauthenticated", self.app.execute, command, expired_proof, wire_version=2)
        self.f.store.close()
        self.f.reopen()
        self.app = self.new_application()
        self.assertEqual(self.query("procedure.command.result.get", recovery), {
            "status": "committed", "original_request_digest": recovery["original_request_digest"], "original_result": committed,
        })
        for changed, options in (
                ({"original_request_digest": "0" * 64}, {}),
                ({"original_operation": "procedure.source.create"}, {}),
                ({"procedure_id": "foreign"}, {}),
                ({}, {"subject": "viewer"}),
                ({}, {"namespace": "other"})):
            with self.subTest(changed=changed, options=options):
                self.assertEqual(self.query("procedure.command.result.get", {**recovery, **changed}, **options),
                                 {"status": "absent"})
        legacy_command = self.f.request("procedure.source.create", fixtures.authored("legacy"), command=True)
        legacy_result = self.f.app.execute(legacy_command, fixtures.proof(legacy_command))
        legacy_lookup = {**recovery, "procedure_id": "legacy", "original_operation": legacy_command["operation"],
                         "original_wire_version": 1, "original_request_id": legacy_command["request_id"],
                         "original_request_digest": Snapshot.of(legacy_command).digest}
        self.assertEqual(self.query("procedure.command.result.get", legacy_lookup)["original_result"], legacy_result)

        unissued = self.request("procedure.source.create", {
            **fixtures.authored("unissued"), "display_metadata": {"title": "Unissued"},
        }, command=True)
        self.assertEqual(self.query("procedure.command.result.get", {
            **legacy_lookup, "procedure_id": "unissued", "original_wire_version": 2,
            "original_request_id": unissued["request_id"], "original_request_digest": Snapshot.of(unissued).digest,
        }), {"status": "absent"})
        self.assertEqual([row["procedure_id"] for row in self.query("procedure.source.catalog", {"cursor": None, "limit": 5})["rows"]],
                         ["legacy", "review"])

    def test_publication_pages_are_exact_and_eligibility_uses_current_owner_selection(self):
        self.install()
        _, imported = self.imported()
        source_ref = self.reconcile(imported["result"]["source_ref"])
        first = self.f.command("procedure.publish", self.f.prepare_publication(source_ref))["result"]
        next_payload = self.f.prepare_publication(source_ref, version="review-v2", expected_version=2)
        second = self.f.command("procedure.publish", next_payload)["result"]
        selected = {"procedure_id": "review", "source_ref": source_ref}
        args = {**selected, "cursor": None, "limit": 1}
        listed = self.query("procedure.publication.list", args)
        self.assertEqual(listed["rows"][0]["binding_ref"], first["binding_ref"])
        after = {**args, "cursor": listed["next_cursor"]}
        self.f.command("procedure.source.create", fixtures.authored("other"))
        self.assertEqual(self.query("procedure.publication.list", after)["rows"][0]["binding_ref"], second["binding_ref"])
        self.f.rejected("cursor_stale", self.query, "procedure.publication.list", after, subject="viewer")

        selection = {**selected, "binding_ref": first["binding_ref"], "pin": first["binding"]["pin"]}
        self.assertEqual(self.query("procedure.publication.eligibility", selection)["eligibility"], "selection_unavailable")
        self.app.publication_selection = Snapshot.of({
            "store": self.f.identity, "source": {**selected, "namespace": "owned"},
            "manifest_sha256": first["binding"]["manifest"]["content_hash"], "review_sha256": "1" * 64,
        })
        self.app.manifest_verifier = fixtures.validate_fixture_manifest
        self.assertEqual(self.query("procedure.publication.eligibility", selection)["eligibility"], "eligible")
        original = self.read_source(source_ref)["imported_document_refs"][0]["artifact"]
        directory = Path(f"{self.f.path}.procedure-objects-{self.f.identity['dataset_epoch']}")
        (directory / f"{original['sha256']}.blob").unlink()
        self.f.rejected("storage_unavailable", self.query, "procedure.publication.eligibility", selection)
        self.f.store.restore_procedure_objects(expected_store=self.f.identity)
        self.assertEqual(self.query("procedure.publication.eligibility", selection)["eligibility"], "eligible")
        wrong = {**selection, "binding_ref": {**first["binding_ref"], "sha256": "0" * 64}}
        self.f.rejected("not_found", self.query, "procedure.publication.eligibility", wrong)
        third = self.f.prepare_publication(source_ref, version="review-v3", expected_version=3)
        self.f.command("procedure.publish", third)
        self.f.rejected("cursor_stale", self.query, "procedure.publication.list", after)
        self.f.command("procedure.source.revise", {**fixtures.authored(), "source_ref": source_ref})
        self.assertEqual(self.query("procedure.publication.eligibility", selection)["eligibility"], "source_superseded")
        self.assertEqual(self.query("procedure.publication.list", args)["rows"][0]["binding_ref"], first["binding_ref"])

    def test_restore_keeps_catalog_history_but_denies_original_result_and_mutation_across_epochs(self):
        self.install()
        command, imported = self.imported()
        source_ref = self.reconcile(imported["result"]["source_ref"])
        published = self.f.command("procedure.publish", self.f.prepare_publication(source_ref))["result"]
        backup = self.f.path.with_name("before-restore.db")
        with closing(sqlite3.connect(backup)) as target:
            self.f.store._db().backup(target)
        self.f.store.close()
        os.chmod(backup, 0o600)
        os.replace(backup, self.f.path)
        with closing(SQLiteStore(self.f.path, _identity_admin=True)) as admin:
            restored = admin.identity_apply(admin.identity_plan("restore"))
        self.f.identity = {key: restored[key] for key in self.f.identity}
        self.f.reopen()
        self.f.store.restore_procedure_objects(expected_store=self.f.identity)
        self.app = self.new_application()
        self.f.rejected("identity_mismatch", self.execute, command)
        recovery = {"procedure_id": "review", "original_operation": command["operation"], "original_wire_version": 2,
                    "original_request_id": command["request_id"], "original_request_digest": Snapshot.of(command).digest}
        self.assertEqual(self.query("procedure.command.result.get", recovery), {"status": "absent"})
        display = self.query("procedure.source.catalog", {"cursor": None, "limit": 5})["rows"][0]
        self.assertEqual(display["source_ref"], source_ref)
        self.assertEqual(display["display_metadata"], imported["result"]["display_metadata"])
        publication = self.query("procedure.publication.list", {"procedure_id": "review", "source_ref": source_ref,
                                                                "cursor": None, "limit": 5})
        self.assertEqual(publication["rows"][0]["binding_ref"], published["binding_ref"])

    def test_canonical_native_vectors_and_operation_scoped_recovery_grant(self):
        path = Path(__file__).parent / "fixtures/procedure-v2/native-requests.json"
        vectors = json.loads(path.read_bytes())["vectors"]
        for vector in vectors:
            with self.subTest(operation=vector["native_operation"]):
                request = Snapshot(vector["request"])
                self.assertEqual(request.digest, vector["request_sha256"])
                self.assertEqual(operation_name(request), vector["native_operation"])
                self.assertEqual(PROCEDURE_V2_OPCODES[request.value["operation"]], vector["opcode"])
                self.assertEqual(resource_for(request.value), vector["resource"])
                v1 = Snapshot.of({**request.value, "schema": f"procedure.{vector['phase']}.v1"})
                if request.value["operation"] != "procedure.source.catalog":
                    with self.assertRaises(DomainError):
                        operation_name(v1)
                else:
                    self.assertNotEqual(operation_name(v1), vector["native_operation"])

        vector = vectors[-1]
        body = json.loads(vector["request"])
        name, resource = vector["native_operation"], vector["resource"]
        store = OwnerRuntimeStore.parse(body["expected_store"], include_activation=True)
        with self.assertRaises(ValueError):
            PermissionRule("operator", name, resource, "allow", 1000, 3000, owner_runtime_store=store)
        with self.assertRaises(ValueError):
            PermissionRule("operator", name, resource, "allow", 1000, 3000,
                           procedure_recovery_operation="runtime.procedure.publish.v1")
        rule = PermissionRule("operator", name, resource, "allow", 1000, 3000, owner_runtime_store=store,
                              procedure_recovery_operation="runtime.procedure.publish.v1")
        policy = ReceiverPolicy(DEFAULT_AUDIENCE, (), (), (rule,))
        policy.require_permission("operator", "key", name, resource, 2000, request=body)
        for changed in (
                {**body, "expected_store": {**body["expected_store"], "activation_id": str(uuid4())}},
                {**body, "payload": {**body["payload"], "original_operation": "procedure.source.import"}}):
            with self.assertRaises(DomainError):
                policy.require_permission("operator", "key", name, resource, 2000, request=changed)
