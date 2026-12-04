"""Disposable startup, exact package selection and native ingress denial checks."""
import io
import json
from pathlib import Path
import sqlite3
import tempfile
from threading import Thread
import unittest
from unittest.mock import Mock, patch
import uuid

from process_runtime import authority
from process_runtime.__main__ import main
from process_runtime.domain import DomainError, Snapshot, sha256
from process_runtime.http_api import make_server
from process_runtime.procedure_composition import (
    CONFIG_SCHEMA, V2_CONFIG_SCHEMA, ProcedureConfigurationError,
    load_procedure_composition,
)
from process_runtime.procedures import COMMANDS, QUERIES, PROCEDURE_OPCODES, ProcedureApplication
from process_runtime.receiver_config import (
    CONFIG_SCHEMA as RECEIVER_SCHEMA, POLICY_SCHEMA, load_receiver_configuration,
)
from process_runtime.sqlite_store import SQLiteStore
from process_runtime_client.client import RuntimeClientError
from process_runtime_client.procedure import ProcedureClient
import test_procedures as fixture


def write(path, value):
    path.write_text(Snapshot.of(value).text)
    path.chmod(0o600)


def store_scope(store):
    with store.transaction() as tx:
        info = tx.store_info("test")
    return {key: info[key] for key in ("store_id", "dataset_epoch", "activation_id")}


class _StartupFixture(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="runtime-procedure-startup-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        # This helper deliberately rejects every request. It provides a bounded
        # pinned executable for startup tests, never native authenticity.
        helper = self.root / "verification-denied"
        helper.write_bytes(b"#!/bin/sh\nexit 89\n")
        helper.chmod(0o700)
        self.policy_file = self.root / "receiver-policy.json"
        self.receiver_config = self.root / "receiver.json"
        self.procedure_config = self.root / "procedure.json"
        self.policy = {"schema": POLICY_SCHEMA, "audience": authority.DEFAULT_AUDIENCE,
                       "keys": [], "descriptors": [], "permissions": [], "revoked_subject_keys": []}
        write(self.policy_file, self.policy)
        write(self.receiver_config, {
            "schema": RECEIVER_SCHEMA, "audience": authority.DEFAULT_AUDIENCE,
            "native_verifier": {"executable": str(helper), "sha256": sha256(helper.read_bytes())},
            "policy_file": str(self.policy_file),
        })

    def configure_candidate_catalog(self):
        # Provision only disposable descriptor pins. The exact operation map is
        # the real receiver map, and the test supplies no production permission.
        self.policy["descriptors"] = [
            {"operation": f"runtime.{operation}.v1", "fingerprint": "a" * 64, "handler_id": "fixture-procedure"}
            for operation in PROCEDURE_OPCODES
        ]
        write(self.policy_file, self.policy)
        return load_receiver_configuration(self.receiver_config)

    def cli(self, database, *, receiver=True, identity_mode="required"):
        args = ["--database", str(database), "--identity-mode", identity_mode,
                "--procedure-config", str(self.procedure_config)]
        if receiver:
            args += ["--receiver-config", str(self.receiver_config)]
        return args


class ProcedureStartup(_StartupFixture):
    def test_v2_requires_both_the_native_catalog_and_the_reviewed_storage_extension(self):
        verifier = self.configure_candidate_catalog()
        owner = fixture.ProcedureTests()
        owner.setUp()
        self.addCleanup(owner.tearDown)
        write(self.procedure_config, {"schema": V2_CONFIG_SCHEMA, "expected_store": owner.identity, "publication": None})
        with self.assertRaisesRegex(ProcedureConfigurationError, "v2 native descriptors"):
            load_procedure_composition(self.procedure_config, verifier)
        self.policy["descriptors"].extend(
            {"operation": f"runtime.{operation}.v2", "fingerprint": "b" * 64, "handler_id": "fixture-procedure-v2"}
            for operation in authority.PROCEDURE_V2_OPCODES)
        write(self.policy_file, self.policy)
        selected = load_procedure_composition(self.procedure_config, verifier)
        with self.assertRaisesRegex(ProcedureConfigurationError, "discovery storage migration"):
            selected.bind(owner.store)
        owner.store.install_procedure_discovery(expected_store=owner.identity)
        procedure = selected.bind(owner.store)
        self.assertEqual(procedure.capabilities(wire_version=2)["schema"], "procedure.capabilities.v2")
        self.assertIsNone(procedure.manifest_verifier)

    def test_unprovisioned_receiver_catalog_rejects_before_opening_storage(self):
        verifier = load_receiver_configuration(self.receiver_config)
        with self.assertRaisesRegex(ProcedureConfigurationError, "native operations and descriptors"):
            load_procedure_composition(self.procedure_config, verifier)
        database = self.root / "missing" / "runtime.db"
        log = io.StringIO()
        with patch("sys.stderr", log), self.assertRaises(SystemExit):
            main(self.cli(database))
        self.assertIn("Procedure native operations and descriptors are unavailable", log.getvalue())
        self.assertFalse(database.parent.exists())

    def test_cli_rejects_absent_receiver_or_legacy_store_mode(self):
        database = self.root / "missing" / "runtime.db"
        for args in (self.cli(database, receiver=False), self.cli(database, identity_mode="legacy")):
            with self.subTest(args=args), patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
                main(args)
        self.assertFalse(database.parent.exists())

    def test_catalog_must_declare_all_operations_without_granting_all(self):
        self.configure_candidate_catalog()
        self.policy["descriptors"].pop()
        write(self.policy_file, self.policy)
        verifier = load_receiver_configuration(self.receiver_config)
        with self.assertRaisesRegex(ProcedureConfigurationError, "native operations and descriptors"):
            load_procedure_composition(self.procedure_config, verifier)
        self.assertEqual(self.policy["permissions"], [])

    def test_procedure_receiver_accepts_exact_resources_and_denies_wide_grants(self):
        rule = {"subject_id":"worker", "operation":"runtime.procedure.source.get.v1",
                "resource":"procedures/owned/sources/review", "effect":"allow", "not_before_ms":1000, "not_after_ms":2000}
        authority.PermissionRule(**rule)
        for change in ({"resource_match":"prefix","resource":"procedures/owned/"}, {"resource":"procedures/owned/catalog"},
                       {"resource":"procedures/Foreign/sources/review"}, {"resource":"procedures/owned/sources/review/extra"}):
            with self.subTest(change=change),self.assertRaises(ValueError):
                authority.PermissionRule(**{**rule, **change})

    def test_receiving_native_procedure_projection_uses_real_catalog_and_separate_wire(self):
        owner = fixture.ProcedureTests()
        owner.setUp()
        self.addCleanup(owner.tearDown)
        request = owner.request("procedure.source.catalog", {"limit":2,"cursor":None})
        selected = Snapshot.of(request)
        name, resource = authority.operation_name(selected), authority.resource_for(selected)
        self.assertEqual((name,resource),("runtime.procedure.source.catalog.v1","procedures/owned/catalog"))
        now = fixture.NOW * 2
        policy = authority.ReceiverPolicy(authority.DEFAULT_AUDIENCE, (), ((name,"a"*64,"owner-procedure"),), (
            authority.PermissionRule("operator",name,resource,"allow",now-1000,now+1000),))
        helper = Mock()
        helper.verify.return_value = {"authenticator_kind":"ed25519_node_and_verifier","context":{
            "audience":authority.DEFAULT_AUDIENCE,"schema_version":4,"operation":name,"resource":resource,
            "descriptor_fingerprint":"a"*64,"handler_id":"owner-procedure","replay_scope":"session:opcode:nonce",
            "subject":{"subject_id":"operator","key_id":"fixture-key"},"issued_at":now//1000-1,"expires_at":now//1000+1,
            "session_id":[1]*16,"nonce":[1]*12,"opcode":0x78}}
        verifier = authority.SecSExecutionAuthorityVerifier(helper,lambda:policy)
        procedure = ProcedureApplication(owner.store, verifier=verifier, clock=lambda:now)
        evidence = Snapshot.of({"schema":"runtime.secs-envelope.v1","packet_hex":"12","signed_context_hex":"34"}).text.encode()
        result = procedure.query(request,evidence)
        self.assertEqual((result["operation"],result["namespace"]),(request["operation"],"owned"))
        self.assertEqual(helper.verify.call_args.args[0]["request_hex"],selected.text.encode().hex())
        helper.verify.return_value["context"]["resource"]="procedures/other/catalog"
        with self.assertRaises(DomainError):
            procedure.query(request,evidence)
        with self.assertRaises(DomainError):
            owner.runtime.query(request, evidence)

    def test_normal_cli_keeps_procedure_routes_disabled(self):
        server = Mock()
        database = self.root / "legacy.db"
        with patch("process_runtime.__main__.make_server", return_value=server) as factory:
            main(["--database", str(database)])
        server.serve_forever.assert_called_once_with()
        self.assertIsNone(factory.call_args.kwargs["procedures"])
        self.assertFalse(Path(str(database) + ".activation.json").exists())

    def test_existing_only_open_denies_missing_legacy_and_uninitialized(self):
        missing = self.root / "absent" / "runtime.db"
        absent_scope = {key: str(uuid.uuid4()) for key in ("store_id", "dataset_epoch", "activation_id")}
        with self.assertRaises(DomainError):
            SQLiteStore(missing, identity_mode="required", expected_existing_store=absent_scope)
        self.assertFalse(missing.parent.exists())
        initialized_path = self.root / "legacy.db"
        SQLiteStore(initialized_path).close()
        uninitialized_path = self.root / "empty.db"
        uninitialized_path.touch(mode=0o600)
        for path in (initialized_path, uninitialized_path):
            with self.subTest(path=path), self.assertRaises(DomainError):
                SQLiteStore(path, identity_mode="required", expected_existing_store=absent_scope)
            self.assertFalse(Path(str(path) + ".activation.json").exists())
        self.assertEqual(uninitialized_path.read_bytes(), b"")

    def test_existing_only_sqlite_connect_cannot_recreate_removed_database(self):
        path = self.root / "runtime.db"
        seed = SQLiteStore(path, identity_mode="required")
        scope = store_scope(seed)
        seed.close()
        connect = sqlite3.connect

        def remove_before_connect(target, *args, **kwargs):
            self.assertEqual(target, path.as_uri() + "?mode=rw")
            self.assertIs(kwargs["uri"], True)
            path.unlink()
            return connect(target, *args, **kwargs)

        with patch("process_runtime.sqlite_store.sqlite3.connect", side_effect=remove_before_connect):
            with self.assertRaises(sqlite3.OperationalError):
                SQLiteStore(path, identity_mode="required", expected_existing_store=scope)
        self.assertFalse(path.exists())

    def test_existing_only_rejects_concurrent_replacement(self):
        path = self.root / "runtime.db"
        replacement = self.root / "other.db"
        seed = SQLiteStore(path, identity_mode="required")
        scope = store_scope(seed)
        seed.close()
        SQLiteStore(replacement, identity_mode="required").close()
        connect = sqlite3.connect

        def replace_before_connect(target, *args, **kwargs):
            replacement.replace(path)
            return connect(target, *args, **kwargs)

        with patch("process_runtime.sqlite_store.sqlite3.connect", side_effect=replace_before_connect):
            with self.assertRaises(DomainError) as denied:
                SQLiteStore(path, identity_mode="required", expected_existing_store=scope)
        self.assertEqual(denied.exception.code, "identity_mismatch")

    def test_mismatched_expected_scope_rejects_before_procedure_recovery(self):
        path = self.root / "runtime.db"
        seed = SQLiteStore(path, identity_mode="required")
        scope = store_scope(seed)
        seed.install_procedures(expected_store=scope)
        seed.close()
        for field in scope:
            wrong = {**scope, field: str(uuid.uuid4())}
            with self.subTest(field=field), patch.object(SQLiteStore, "_settle_procedure_files") as recover:
                with self.assertRaises(DomainError) as denied:
                    SQLiteStore(path, identity_mode="required", expected_existing_store=wrong)
                self.assertEqual(denied.exception.code, "identity_mismatch")
                recover.assert_not_called()

    def test_explicit_source_only_setup_requires_no_frank_and_cannot_publish(self):
        owner = fixture.ProcedureTests()
        owner.setUp()
        self.addCleanup(owner.tearDown)
        verifier = self.configure_candidate_catalog()
        write(self.procedure_config, {"schema": CONFIG_SCHEMA, "expected_store": owner.identity,
                                      "publication": None})
        with patch("process_runtime_client.procedure_review_selection.metadata.distribution",
                   side_effect=AssertionError("Source-only setup does not import Frank")):
            composition = load_procedure_composition(self.procedure_config, verifier)
            app = composition.bind(owner.store)
        self.assertIsNone(app.manifest_verifier)
        # The test's seeded owner verifier supplies a synthetic scoped source
        # authorization. The actual CLI channel still needs released mappings.
        source_only = ProcedureApplication(owner.store, verifier=owner.verifier,
                                           manifest_verifier=app.manifest_verifier, clock=lambda: fixture.NOW)
        request = owner.request("procedure.source.create", fixture.authored(), command=True)
        retained = source_only.execute(request, fixture.proof(request))["result"]
        payload = owner.prepare_publication(retained["source_ref"])
        request = owner.request("procedure.publish", payload, command=True)
        with self.assertRaises(DomainError) as denied:
            source_only.execute(request, fixture.proof(request))
        self.assertEqual(denied.exception.code, "not_ready")

    def test_native_shaped_wrong_channel_denies_on_optional_router(self):
        owner = fixture.ProcedureTests()
        owner.setUp()
        self.addCleanup(owner.tearDown)
        verified = load_receiver_configuration(self.receiver_config)
        procedures = ProcedureApplication(owner.store, verifier=verified, audience=verified.audience)
        server = make_server(owner.runtime, procedures=procedures)
        thread = Thread(target=server.serve_forever)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        client = ProcedureClient(f"http://127.0.0.1:{server.server_port}")
        capabilities = client.capabilities()
        self.assertEqual((capabilities["queries"], capabilities["commands"]), (list(QUERIES), list(COMMANDS)))
        transport_fixture = Path(__file__).parent / "fixtures/authority/native-secs-v4.json"
        native = next(item for item in json.loads(transport_fixture.read_bytes())["fixtures"]
                      if item["name"] == "command")
        request = owner.request("procedure.source.catalog", {"limit": 2, "cursor": None})
        with self.assertRaises(RuntimeClientError):
            client.query(request, Snapshot.of(native["envelope"]).text.encode())
        with owner.store.transaction() as tx:
            self.assertEqual(tx.procedure_repository().visible_revision(namespace="owned"), 0)


if __name__ == "__main__":
    unittest.main()
