"""Exact owner version details remain independently admitted from graph reads."""
import json
from pathlib import Path
from threading import Thread
import unittest
from uuid import uuid4

from process_runtime.application import Runtime
from process_runtime.authority import (DEFAULT_AUDIENCE, OWNER_OPCODES, OwnerRuntimeStore, PermissionRule,
                                       ReceiverPolicy, operation_name, resource_for)
from process_runtime.domain import DomainError, Snapshot
from process_runtime.http_api import make_server
from process_runtime.ports import VerifiedAuthority
from process_runtime_client.owner import OwnerRuntimeClient
from process_runtime_client.version_details_contract import QUERY_SCHEMA, RESULT_SCHEMA
import test_procedures as fixtures


class FixtureVerifier:
    mode = "production_verified"
    calls_until_denied = None

    def verify(self, *, envelope, command, now_ms):
        if self.calls_until_denied is not None:
            if self.calls_until_denied == 0:
                raise DomainError("forbidden", "Fixture authority revoked")
            self.calls_until_denied -= 1
        proof = json.loads(envelope)
        return VerifiedAuthority("service-reader", "fixture-key", DEFAULT_AUDIENCE, proof["operation"],
                                 proof["resource"], proof["digest"], fixtures.NOW, fixtures.NOW + 60_000,
                                 "1" * 32, OWNER_OPCODES[proof["operation"]], proof["nonce"], "a" * 64, self.mode)


def proof(body):
    snapshot = Snapshot.of(body)
    return Snapshot.of({"operation": body["operation"], "resource": resource_for(snapshot),
                        "digest": snapshot.digest, "nonce": uuid4().hex[:24]}).text.encode()


class VersionDetailsTests(unittest.TestCase):
    def setUp(self):
        self.owner = fixtures.ProcedureTests()
        self.owner.setUp()
        self.addCleanup(self.owner.tearDown)
        self.verifier = FixtureVerifier()
        self.runtime = Runtime(self.owner.store, verifier=self.verifier, environment="test",
                               allow_local_dev_untrusted=True, clock=lambda: fixtures.NOW)
        value = fixtures.draft()
        step = value["steps"][0]
        name = next(iter(step["inputs"]))
        step["bindings"][name] = {"source": "literal", "value": 7}
        self.source_draft = value
        self.owner.runtime_command("process.draft.put", {"draft": value, "provenance": {
            "source_id": "test", "media_type": "application/json", "content_hash": Snapshot.of(value).digest,
            "parser": "explicit-json-v1", "uncertainties": [],
        }})
        published = self.owner.runtime_command("process.publish", {
            "process_id": value["process_id"], "draft_revision": 1, "version_id": "version-1",
        }, version=1)
        self.details = {"schema": QUERY_SCHEMA, "operation": "version.details", "request_id": "exact-version",
                        "expected_store": self.owner.identity, "payload": {"pin": published["result"]["pin"]}}

    def test_wire_sdk_reads_exact_version_and_topology_read_omits_literals(self):
        server = make_server(self.runtime)
        worker = Thread(target=server.serve_forever)
        worker.start()
        try:
            sdk = OwnerRuntimeClient(f"http://127.0.0.1:{server.server_port}", authority=proof)
            before = self.owner.store.event_high_watermark()
            result = sdk.version_details(self.details)
            data = result["data"]
            self.assertEqual(result["schema"], RESULT_SCHEMA)
            self.assertEqual(data["store"], self.owner.identity)
            self.assertEqual(data["source_draft"], self.source_draft)
            self.assertEqual(Snapshot.of(data["compiled"]).digest, data["pin"]["compilation_hash"])

            graph = {**self.details, "schema": "owner.runtime-query.v1", "operation": "version.graph",
                     "expected_store": {name: self.owner.identity[name] for name in ("store_id", "dataset_epoch")}}
            self.assertEqual(set(sdk.version_graph(graph)["data"]),
                             {"store", "pin", "source_revision", "observed_at_ms", "graph", "graph_sha256"})
            self.owner.rejected("forbidden", self.runtime.owner_query, self.details, proof(graph))
            self.assertEqual(self.owner.store.event_high_watermark(), before)
        finally:
            server.shutdown()
            server.server_close()
            worker.join()

    def test_detail_observation_requires_production_scope_current_activation_and_recheck(self):
        other = {**self.details, "expected_store": {**self.owner.identity, "activation_id": str(uuid4())}}
        self.owner.rejected("identity_mismatch", self.runtime.owner_query, other, proof(other))
        stale = {**self.details, "payload": {"pin": {**self.details["payload"]["pin"], "compilation_hash": "0" * 64}}}
        self.owner.rejected("storage_unavailable", self.runtime.owner_query, stale, proof(stale))
        self.verifier.mode = "local_dev_untrusted"
        self.owner.rejected("unauthenticated", self.runtime.owner_query, self.details, proof(self.details))
        self.verifier.mode = "production_verified"
        self.verifier.calls_until_denied = 1
        self.owner.rejected("forbidden", self.runtime.owner_query, self.details, proof(self.details))

    def test_exact_owner_activation_and_resource_permission(self):
        path = Path(__file__).parent / "fixtures/owner-version-details-v1/native-request.json"
        vector = json.loads(path.read_bytes())
        snapshot = Snapshot(vector["request"])
        self.assertEqual(snapshot.digest, vector["request_sha256"])
        self.assertEqual(operation_name(snapshot), vector["native_operation"])
        self.assertEqual(resource_for(snapshot), vector["resource"])
        self.assertEqual(OWNER_OPCODES[snapshot.value["operation"]], vector["opcode"])
        name, resource = vector["native_operation"], vector["resource"]
        request = snapshot.value
        store = OwnerRuntimeStore.parse(request["expected_store"], include_activation=True)
        with self.assertRaises(ValueError):
            PermissionRule("reader", name, resource, "allow", 1000, 3000)
        with self.assertRaises(ValueError):
            PermissionRule("reader", name, "versions/", "allow", 1000, 3000, resource_match="prefix",
                           owner_runtime_store=store)
        rule = PermissionRule("reader", name, resource, "allow", 1000, 3000, owner_runtime_store=store)
        policy = ReceiverPolicy(DEFAULT_AUDIENCE, (), (), (rule,))
        policy.require_permission("reader", "key", name, resource, 2000, request=request)
        with self.assertRaises(DomainError):
            changed = {**request, "expected_store": {**request["expected_store"], "activation_id": str(uuid4())}}
            policy.require_permission("reader", "key", name, resource, 2000, request=changed)
