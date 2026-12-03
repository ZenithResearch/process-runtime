"""Exact owner-bound redacted graph/run projection qualifications."""
from copy import deepcopy
import json
import unittest
from process_runtime.domain import DomainError,Snapshot
from process_runtime_client.owner import validate_owner_wire,validate_observation
import test_owner_foundation as fixtures

class OwnerGraphObservationTests(fixtures.OwnerRuntimeTests):
    def test_graph_and_run_projection_bound_pin_and_redaction(self):
        query=self.owner('version.graph',{'pin':self.pin});value=self.invoke(query);validate_owner_wire(value,'query_result');validate_observation(value,query)
        self.assertEqual(value['data']['pin'],self.pin);self.assertNotIn('bindings',json.dumps(value));self.assertNotIn('inputs',json.dumps(value))
        query=self.owner('run.observation',{'run_id':'run-1','expected_run_version':None,'pin':self.pin});value=self.invoke(query);validate_owner_wire(value,'query_result');validate_observation(value,query)
        self.assertEqual(value['data']['run']['version'],1);self.assertEqual([s['step_id'] for s in value['data']['steps']],['a-consumer','z-source']);self.assertNotIn('inputs',json.dumps(value));self.assertNotIn('outputs',json.dumps(value))
        stale=self.owner('run.observation',{'run_id':'run-1','expected_run_version':2,'pin':self.pin})
        with self.assertRaises(DomainError) as caught:self.invoke(stale)
        self.assertEqual(caught.exception.code,'version_conflict')
    def test_other_store_and_wrong_pin_cannot_read_equal_local_ids(self):
        query=self.owner('version.graph',{'pin':self.pin});query['expected_store']['dataset_epoch']='11111111-1111-4111-8111-111111111111'
        with self.assertRaises(DomainError) as caught:self.invoke(query)
        self.assertEqual(caught.exception.code,'identity_mismatch')
        pin=deepcopy(self.pin);pin['compilation_hash']='0'*64
        with self.assertRaises(DomainError):self.invoke(self.owner('version.graph',{'pin':pin}))
        from process_runtime.authority import DenyAllVerifier
        self.runtime.verifier=DenyAllVerifier()
        with self.assertRaises(DomainError):self.runtime.owner_query(self.owner('version.graph',{'pin':self.pin}))
    def test_closed_consumer_rejects_extra_values_misbound_run_and_graph_edges(self):
        q=self.owner('version.graph',{'pin':self.pin});good=self.invoke(q)
        for change in (lambda v:v['data'].update(inputs={'secret':'x'}),lambda v:v['data']['graph']['nodes'].append(deepcopy(v['data']['graph']['nodes'][0])),lambda v:v['data']['graph']['nodes'][0].update(depends_on=['missing'])):
            value=deepcopy(good);change(value)
            with self.assertRaises(Exception):validate_owner_wire(value,'query_result');validate_observation(value,q)
        q=self.owner('run.observation',{'run_id':'run-1','expected_run_version':None,'pin':self.pin});value=self.invoke(q);value['data']['run']['run_id']='another'
        with self.assertRaises(ValueError):validate_observation(value,q)

    def test_run_projection_cannot_substitute_record_id_or_revision(self):
        from process_runtime.ports import Record,RecordKind as K
        with self.store.transaction() as tx:
            old=tx.get(K.PROCESS_RUN,'run-1');value=old.value.value
            tx.replace(Record(K.PROCESS_RUN,old.record_id,old.version+1,Snapshot.of({**value,'run_id':'different','version':old.version+1})),expected_version=old.version)
        with self.assertRaises(DomainError) as caught:self.invoke(self.owner('run.observation',{'run_id':'run-1','expected_run_version':None,'pin':self.pin}))
        self.assertEqual(caught.exception.code,'storage_unavailable')

    def test_step_projection_cannot_swap_two_compiled_step_keys(self):
        from process_runtime.ports import Record,RecordKind as K
        from process_runtime.application import step_key
        with self.store.transaction() as tx:
            old=tx.get(K.STEP_RUN,step_key('run-1','a-consumer'));value=old.value.value
            tx.replace(Record(K.STEP_RUN,old.record_id,old.version+1,Snapshot.of({**value,'step_id':'z-source','version':old.version+1})),expected_version=old.version)
        with self.assertRaises(DomainError) as caught:self.invoke(self.owner('run.observation',{'run_id':'run-1','expected_run_version':None,'pin':self.pin}))
        self.assertEqual(caught.exception.code,'storage_unavailable')

# Reuse only the owner setup, not every inherited conformance test.
for _name in dir(fixtures.OwnerRuntimeTests):
    if _name.startswith("test_"):setattr(OwnerGraphObservationTests,_name,None)
