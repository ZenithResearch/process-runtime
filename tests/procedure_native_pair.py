"""Check real issued Procedure proofs against the pinned native receiver and exact SDK routes."""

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
from process_runtime.procedure_composition import CONFIG_SCHEMA, load_procedure_composition
from process_runtime.receiver_config import CONFIG_SCHEMA as RECEIVER_SCHEMA, load_receiver_configuration
from process_runtime.sqlite_store import SQLiteStore
from process_runtime.store_identity import new_metadata
from process_runtime_client.client import RuntimeClientError
from process_runtime_client.procedure import ProcedureClient
from test_procedure_composition import write


class PairedProcedureProofs(unittest.TestCase):
    def test_issued_create_exact_resume_and_fresh_catalog_on_the_real_receiver(self):
        fixture = json.loads(Path(os.environ["HUB_PROCEDURE_PROOF_FIXTURE"]).read_bytes())
        helper = Path(os.environ["PROCESS_RUNTIME_NATIVE_VERIFIER"]).resolve(strict=True)
        identity, clock = fixture["expected_store"], lambda: fixture["clock_ms"]
        directory = tempfile.TemporaryDirectory(prefix="runtime-procedure-native-pair-")
        self.addCleanup(directory.cleanup)
        root = Path(directory.name).resolve()
        metadata = {**new_metadata(), **identity, "iri_namespace":"urn:zenith:runtime-store:"+identity["store_id"]+":"}
        database = root/"runtime.sqlite"
        with patch("process_runtime.store_identity.new_metadata", return_value=metadata):
            store = SQLiteStore(database, identity_mode="required")
        self.addCleanup(store.close)
        store.install_procedures(expected_store=identity)
        write(root/"policy.json", fixture["receiver_policy"])
        write(root/"receiver.json", {"schema":RECEIVER_SCHEMA,"audience":fixture["receiver_policy"]["audience"],
            "native_verifier":{"executable":str(helper),"sha256":hashlib.sha256(helper.read_bytes()).hexdigest()},
            "policy_file":str(root/"policy.json")})
        write(root/"procedure.json", {"schema":CONFIG_SCHEMA,"expected_store":identity,"publication":None})
        verifier = load_receiver_configuration(root/"receiver.json")
        procedure = load_procedure_composition(root/"procedure.json", verifier).bind(store)
        procedure.clock = clock
        runtime = Runtime(store, verifier=verifier, clock=clock)
        server = make_server(runtime, procedures=procedure)
        runner = Thread(target=server.serve_forever)
        runner.start()
        self.addCleanup(runner.join)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        client = ProcedureClient(f"http://127.0.0.1:{server.server_port}")

        def exact(phase):
            entry = fixture[phase]
            return json.loads(entry["request_utf8"]), json.dumps(entry["envelope"],sort_keys=True,separators=(",",":")).encode()

        create,evidence=exact("create")
        request,resume_evidence=exact("resume")
        self.assertEqual((create,evidence),(request,resume_evidence))
        original=client.execute(create,evidence=evidence)
        self.assertEqual(client.execute(request,evidence=resume_evidence),{**original,"duplicate":True})
        catalog,query_evidence=exact("catalog")
        page=client.query(catalog,evidence=query_evidence)["data"]
        self.assertEqual(page["rows"][0]["source_ref"],original["result"]["source_ref"])
        with self.assertRaises(RuntimeClientError):
            client.query({**catalog,"namespace":"foreign"},evidence=query_evidence)
        with self.assertRaises(RuntimeClientError):
            client.execute(create,evidence=query_evidence)
        with store.transaction() as tx:
            self.assertEqual(tx.procedure_repository().visible_revision(namespace=create["namespace"]),1)


if __name__=="__main__":
    unittest.main()
