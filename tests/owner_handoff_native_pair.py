"""Check a genuine scoped Native proof using the normal Runtime owner SDK routes."""

import hashlib
import json
import os
from pathlib import Path
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch

from process_runtime.application import Runtime
from process_runtime.http_api import make_server
from process_runtime.receiver_config import CONFIG_SCHEMA, load_receiver_configuration
from process_runtime.sqlite_store import SQLiteStore
from process_runtime.store_identity import new_metadata
from process_runtime_client.client import RuntimeClientError
from process_runtime_client.owner import OwnerRuntimeClient
from test_procedure_composition import write


class RuntimeNativeHandoffPair(unittest.TestCase):
    def test_signed_handoff_inspection_and_legacy_scope_denial(self):
        fixture = json.loads(Path(os.environ["HUB_HANDOFF_PROOF_FIXTURE"]).read_bytes())
        helper = Path(os.environ["PROCESS_RUNTIME_NATIVE_VERIFIER"]).resolve(strict=True)
        identity = fixture["expected_store"]
        temp = tempfile.TemporaryDirectory(prefix="runtime-handoff-native-pair-")
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        metadata = {**new_metadata(), **identity,"iri_namespace":"urn:zenith:runtime-store:"+identity["store_id"]+":"}
        with patch("process_runtime.store_identity.new_metadata",return_value=metadata):
            store = SQLiteStore(root/"runtime.db",identity_mode="required")
        self.addCleanup(store.close)
        policy = fixture["receiver_policy"]
        write(root/"policy.json",policy)
        write(root/"receiver.json",{"schema":CONFIG_SCHEMA,"audience":policy["audience"],"policy_file":str(root/"policy.json"),
            "native_verifier":{"executable":str(helper),"sha256":hashlib.sha256(helper.read_bytes()).hexdigest()}})
        verifier = load_receiver_configuration(root/"receiver.json")
        runtime = Runtime(store,verifier=verifier,clock=lambda:fixture["clock_ms"])
        server = make_server(runtime)
        runner = Thread(target=server.serve_forever)
        runner.start()
        self.addCleanup(runner.join)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        client=OwnerRuntimeClient(f"http://127.0.0.1:{server.server_port}")
        entry=fixture["inspect"]
        query=json.loads(entry["request_utf8"])
        proof=json.dumps(entry["envelope"],sort_keys=True,separators=(",",":")).encode()
        report=client.inspect_handoff(query,evidence=proof)["data"]
        self.assertEqual(report["disposition"],"not_admitted")
        self.assertEqual(report["store"],{**identity,"activation_id":metadata["activation_id"]})
        self.assertEqual({key:report[key] for key in query["payload"]},query["payload"])
        with self.assertRaises(RuntimeClientError):
            client.inspect_handoff({**query,"payload":{**query["payload"],"event_id":"foreign-event"}},evidence=proof)
        write(root/"policy.json",{**policy,"permissions":[{key:value for key,value in rule.items() if key!="owner_runtime_store"}
                                                         for rule in policy["permissions"]]})
        with self.assertRaises(RuntimeClientError) as denied:
            client.inspect_handoff(query,evidence=proof)
        self.assertEqual(denied.exception.code,"forbidden")


if __name__=="__main__":
    unittest.main()
