"""Disposable owner identity, atomic retirement and complete settlement regressions."""
import concurrent.futures
from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch
import uuid

from process_runtime.application import Runtime, stable_id
from process_runtime.authority import ALL_OPCODES, LocalDevUntrustedVerifier, local_dev_envelope
from process_runtime.domain import DomainError, Snapshot
from process_runtime.ports import Record, RecordKind as K
from process_runtime.sqlite_store import SQLiteStore, SCHEMA_CHECKSUM
from process_runtime import store_identity as identity
from process_runtime.owner_contracts import validate as validate_owner
import test_application


class StoreIdentityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / 'runtime.db'
        self.store = None

    def tearDown(self):
        if self.store is not None:
            self.store.close()
        self.temp.cleanup()

    def admin(self):
        self.store = SQLiteStore(self.path, _identity_admin=True)
        return self.store

    def fresh(self):
        self.store = SQLiteStore(self.path, identity_mode='required')
        return self.store

    def test_explicit_legacy_migration_preserves_records_results_events_and_v1_checksum(self):
        self.store = SQLiteStore(self.path)
        with self.store.transaction() as tx:
            tx.insert(Record(K.PROCESS_RUN, 'r', 1, Snapshot.of({'state':'pending'})))
            tx.append_event(Snapshot.of({'sequence':1,'kind':'retained'}))
        self.store.close()
        with self.assertRaises(DomainError) as caught:
            SQLiteStore(self.path, identity_mode='required')
        self.assertEqual(caught.exception.code, 'identity_required')
        admin = self.admin(); plan = admin.identity_plan()
        self.assertEqual(admin._db().execute('PRAGMA user_version').fetchone()[0], 1)
        with self.assertRaises(DomainError):
            with admin.transaction():
                self.fail('offline admin executed Runtime transaction')
        applied = admin.identity_apply(plan); admin.close()
        self.store = SQLiteStore(self.path, identity_mode='required')
        self.assertEqual(self.store.get(K.PROCESS_RUN,'r').value.value, {'state':'pending'})
        self.assertEqual(self.store.events(after=0,limit=10)[0].value['kind'], 'retained')
        self.assertEqual(self.store._db().execute('SELECT checksum FROM migration_journal WHERE version=1').fetchone()[0], SCHEMA_CHECKSUM)
        with self.store.transaction() as tx:
            first = tx.store_info('describe')
        self.assertEqual(first['store_id'], applied['store_id'])
        self.store.close(); self.store = SQLiteStore(self.path)  # legacy cannot bypass an identified store
        with self.store.transaction() as tx:
            self.assertEqual(tx.store_info('describe')['dataset_epoch'], first['dataset_epoch'])
        self.assertFalse(self.store.journal_path.exists())

    def test_plan_is_bound_to_logical_content_and_physical_database(self):
        self.store = SQLiteStore(self.path)
        self.store.close(); admin = self.admin(); plan = admin.identity_plan(); admin.close()
        self.store = SQLiteStore(self.path)
        with self.store.transaction() as tx:
            tx.insert(Record(K.PROCESS_RUN, 'new', 1, Snapshot.of({'state':'pending'})))
        self.store.close(); admin = self.admin()
        with self.assertRaises(DomainError) as caught:
            admin.identity_apply(plan)
        self.assertEqual(caught.exception.code,'version_conflict')
        self.assertEqual(admin._db().execute('PRAGMA user_version').fetchone()[0], 1)
        self.assertFalse(admin.journal_path.exists())

    def test_recovery_before_commit_reuses_exact_reviewed_identity(self):
        self.store = SQLiteStore(self.path); self.store.close(); admin = self.admin(); plan = admin.identity_plan()
        real = identity.private_json
        def crash(path, value):
            real(path, value)
            raise RuntimeError('death before database commit')
        with patch('process_runtime.sqlite_store.identity.private_json', side_effect=crash), self.assertRaises(RuntimeError):
            admin.identity_apply(plan)
        admin.close(); admin = self.admin()
        result = admin.identity_recover()
        self.assertEqual(result['store_id'],plan['after']['store_id'])
        self.assertEqual(result['activation_id'],plan['after']['activation_id'])
        admin.close(); self.store=SQLiteStore(self.path, identity_mode='required')
        self.store.check_ready()

    def test_recovery_after_commit_reuses_identity_and_refuses_unreviewed_startup(self):
        self.store = SQLiteStore(self.path); self.store.close(); admin = self.admin(); plan = admin.identity_plan()
        with patch.object(admin, '_activate_identity', side_effect=RuntimeError('death after commit')), self.assertRaises(RuntimeError):
            admin.identity_apply(plan)
        admin.close()
        with self.assertRaises(DomainError):
            SQLiteStore(self.path)
        admin = self.admin(); result = admin.identity_recover()
        self.assertEqual(result['dataset_epoch'],plan['after']['dataset_epoch'])
        admin.close(); self.store=SQLiteStore(self.path, identity_mode='required')
        self.store.check_ready()
        with sqlite3.connect(self.path) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM owner_metadata').fetchone()[0],1)

    def test_copied_database_and_activation_are_not_a_second_live_owner(self):
        self.fresh(); self.store.close()
        copy = self.path.with_name('copy.db')
        shutil.copy2(self.path, copy)
        shutil.copy2(str(self.path)+'.activation.json', str(copy)+'.activation.json')
        with self.assertRaises(DomainError) as caught:
            SQLiteStore(copy, identity_mode='required')
        self.assertEqual(caught.exception.code,'identity_mismatch')
        # The original activation remains usable and unchanged.
        self.store=SQLiteStore(self.path, identity_mode='required'); self.store.check_ready()

    def test_guard_checks_activation_and_physical_binding_inside_each_transaction(self):
        self.fresh(); original = self.store.activation_path.read_bytes()
        with self.assertRaises(DomainError):
            with self.store.transaction() as tx:
                tx.insert(Record(K.PROCESS_RUN,'rolled-back',1,Snapshot.of({'state':'pending'})))
                self.store.activation_path.write_text('{}')
        self.store.activation_path.write_bytes(original)
        self.assertIsNone(self.store.get(K.PROCESS_RUN,'rolled-back'))
        old = self.path.with_name('old.db')
        self.path.rename(old); shutil.copy2(old,self.path)
        with self.assertRaises(DomainError):
            self.store.check_ready()
        with self.assertRaises(DomainError):
            self.store.get(K.PROCESS_RUN,'rolled-back')

    def test_private_activation_rejects_links_public_modes_duplicates_and_raced_names(self):
        self.fresh(); path=self.store.activation_path; original=path.read_bytes()
        os.chmod(path,0o644)
        with self.assertRaises(DomainError): identity.read_private(path)
        os.chmod(path,0o600)
        link=path.with_name('activation-link'); link.symlink_to(path)
        with self.assertRaises(DomainError): identity.read_private(link)
        hard=path.with_name('activation-hard'); os.link(path,hard)
        with self.assertRaises(DomainError): identity.read_private(path)
        hard.unlink()
        path.write_text('{"x":1,"x":2}')
        with self.assertRaises(DomainError): identity.read_private(path)
        path.write_bytes(original)
        real_read=os.read; replaced=[False]
        def race(fd, size):
            data=real_read(fd,size)
            if not replaced[0]:
                replaced[0]=True
                replacement=path.with_name('replacement')
                replacement.write_bytes(original); replacement.chmod(0o600); os.replace(replacement,path)
            return data
        with patch('process_runtime.store_identity.os.read',side_effect=race), self.assertRaises(DomainError):
            identity.read_private(path)

    def test_explicit_move_preserves_epoch_restore_advances_epoch_and_metadata_is_append_only(self):
        self.fresh(); before=self.store._metadata(); self.store.close()
        moved=self.path.with_name('moved.db'); old_path=self.path
        old_path.rename(moved)
        Path(str(old_path)+'.activation.json').rename(str(moved)+'.activation.json')
        self.path=moved
        admin=self.admin(); plan=admin.identity_plan('move'); moved_info=admin.identity_apply(plan)
        self.assertEqual(moved_info['store_id'],before['store_id'])
        self.assertEqual(moved_info['dataset_epoch'],before['dataset_epoch'])
        self.assertNotEqual(moved_info['activation_id'],before['activation_id'])
        restore=admin.identity_plan('restore'); restored=admin.identity_apply(restore)
        self.assertEqual(restored['store_id'],before['store_id'])
        self.assertNotEqual(restored['dataset_epoch'],before['dataset_epoch'])
        self.assertEqual(admin._db().execute('SELECT COUNT(*) FROM owner_metadata').fetchone()[0],3)
        with self.assertRaises(sqlite3.IntegrityError):
            admin._db().execute('DELETE FROM owner_metadata')
        admin.close(); self.store=SQLiteStore(self.path,identity_mode='required'); self.store.check_ready()

    def test_completed_identity_retry_and_lost_activation_ack_recover_exact_original_result(self):
        self.store=SQLiteStore(self.path);self.store.close();admin=self.admin();plan=admin.identity_plan()
        activate=admin._activate_identity
        def lose_ack(value):
            activate(value)
            raise RuntimeError('activation completed before response was lost')
        with patch.object(admin,'_activate_identity',side_effect=lose_ack),self.assertRaises(RuntimeError):
            admin.identity_apply(plan)
        self.assertFalse(admin.journal_path.exists())
        recovered=admin.identity_recover()
        self.assertEqual(recovered,admin.identity_apply(plan))
        self.assertEqual(recovered['store_id'],plan['after']['store_id'])
        admin.close();admin=self.admin()
        self.assertEqual(recovered,admin.identity_apply(plan))
        self.assertEqual(recovered,admin.identity_recover())
        self.assertEqual(admin._db().execute('SELECT COUNT(*) FROM owner_metadata').fetchone()[0],1)

    def test_open_process_cannot_adopt_a_new_valid_epoch_or_activation(self):
        self.fresh();before=self.store._expected_metadata
        # Fault-inject an owner transition behind an existing application handle.
        # A real offline transition also requires releasing the writer lock.
        self.store._identity_admin=True
        try:
            plan=self.store.identity_plan('restore');self.store.identity_apply(plan)
        finally:
            self.store._identity_admin=False
        self.assertNotEqual(before['dataset_epoch'],plan['after']['dataset_epoch'])
        with self.assertRaises(DomainError) as caught:self.store.check_ready()
        self.assertEqual(caught.exception.code,'identity_mismatch')
        with self.assertRaises(DomainError):
            with self.store.transaction():self.fail('old process silently adopted a valid new epoch')
        self.store.close();self.store=SQLiteStore(self.path,identity_mode='required');self.store.check_ready()

    def test_readonly_clone_keeps_snapshot_inactive_even_if_file_permissions_are_changed(self):
        self.fresh();self.store.close();admin=self.admin()
        destination=self.path.with_name('archive.db')
        result=admin.identity_clone(destination)
        self.assertFalse(result['active'])
        self.assertFalse(Path(str(destination)+'.activation.json').exists())
        self.assertEqual(destination.stat().st_mode & 0o777,0o400)
        os.chmod(destination,0o600)
        with self.assertRaises(DomainError) as caught:SQLiteStore(destination)
        self.assertEqual(caught.exception.code,'identity_mismatch')

    def test_legacy_restart_cannot_ignore_retained_owner_metadata_or_activation(self):
        self.fresh();self.store.close()
        with sqlite3.connect(self.path) as db:
            db.execute('PRAGMA user_version=1')
            db.execute('DELETE FROM migration_journal WHERE version=2')
        with self.assertRaises(DomainError) as caught:SQLiteStore(self.path)
        self.assertEqual(caught.exception.code,'identity_mismatch')
        with sqlite3.connect(self.path) as db:
            db.execute('DROP TABLE owner_metadata')
        with self.assertRaises(DomainError) as caught:SQLiteStore(self.path)
        self.assertEqual(caught.exception.code,'identity_mismatch')

    def test_required_fresh_init_does_not_adopt_a_file_created_after_its_probe(self):
        real_open=os.open;injected=[False]
        def race(path,flags,*args):
            if Path(path).resolve()==self.path.resolve() and not injected[0]:
                injected[0]=True
                fd=real_open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
            return real_open(path,flags,*args)
        with patch('process_runtime.sqlite_store.os.open',side_effect=race),self.assertRaises(DomainError) as caught:
            SQLiteStore(self.path,identity_mode='required')
        self.assertEqual(caught.exception.code,'identity_required')
        self.assertEqual(self.path.stat().st_size,0)

    def test_open_identified_process_refuses_future_schema_before_read_or_write(self):
        self.fresh();self.store._db().execute('PRAGMA user_version=3')
        for action in (lambda:self.store.get(K.PROCESS_RUN,'missing'),self.store.check_ready,self.store.event_high_watermark):
            with self.assertRaises(DomainError) as caught:action()
            self.assertEqual(caught.exception.code,'incompatible_version')
        with self.assertRaises(DomainError):
            with self.store.transaction():self.fail('unsupported future schema served')

    def test_schema_upgrade_during_transaction_rolls_back_staged_writes(self):
        self.fresh()
        with self.assertRaises(DomainError) as caught:
            with self.store.transaction() as tx:
                tx.insert(Record(K.PROCESS_RUN,'not-committed',1,Snapshot.of({'state':'pending'})))
                self.store._db().execute('PRAGMA user_version=3')
        self.assertEqual(caught.exception.code,'incompatible_version')
        self.assertEqual(self.store._db().execute('PRAGMA user_version').fetchone()[0],2)
        self.assertIsNone(self.store.get(K.PROCESS_RUN,'not-committed'))


class OwnerRuntimeTests(test_application.RuntimeApplicationTests):
    """Also rerun existing application conformance against the identified schema."""
    def setUp(self):
        super().setUp()
        self.store.close()
        admin=SQLiteStore(self.path,_identity_admin=True)
        admin.identity_apply(admin.identity_plan()); admin.close()
        self.store=SQLiteStore(self.path,identity_mode='required')
        self.runtime=Runtime(self.store,verifier=LocalDevUntrustedVerifier('test-subject'), environment='test',
                             allow_local_dev_untrusted=True,clock=lambda:self.now[0])
        # Existing application helpers use the original test verifier for v1.
        self.runtime.verifier=self.verifier
        with self.store.transaction() as tx:
            info=tx.store_info('test-store')
        self.expected={k:info[k] for k in ('store_id','dataset_epoch')}

    def owner(self, operation, payload=None, request_id=None):
        value={'schema':'owner.runtime-command.v1' if operation in ('handoff.retire','handoff.consume','run.cancel') else
               'owner.store-query.v1' if operation=='store.describe' else 'owner.runtime-query.v1',
               'request_id':request_id or str(uuid.uuid4()),'operation':operation,'expected_store':self.expected}
        if payload is not None: value['payload']=payload
        return value

    def invoke(self, value):
        # Use the shipped explicit-development verifier, not fabricated authority.
        old=self.runtime.verifier
        self.runtime.verifier=LocalDevUntrustedVerifier('test-subject')
        snapshot=validate_owner(value)
        envelope=local_dev_envelope(snapshot,now_ms=self.now[0],session_id='1'*32,nonce=uuid.uuid4().hex[:24])
        try:
            action=self.runtime.owner_execute if value['schema']=='owner.runtime-command.v1' else self.runtime.owner_query
            return action(value,envelope)
        finally:
            self.runtime.verifier=old

    def handoff(self, event='event-retire'):
        return {'schema':'service.runtime-handoff.v1','source':'service://source-store','event_id':event,
                'request_id':'request-1','case_id':'case-1','plan_revision_id':'plan-1','pin':self.pin,
                'inputs':{'number':7},'idempotency_key':'handoff-'+event}

    def retirement(self, handoff, request_id=None):
        return self.owner('handoff.retire',{'source':handoff['source'],'event_id':handoff['event_id'],
                                         'payload_digest':Snapshot.of(handoff).digest},request_id)

    def test_owner_identity_is_exact_bound_closed_and_receiver_authorized(self):
        info=self.invoke(self.owner('store.describe'))
        self.assertEqual(set(info),{'schema','request_id','service','store_id','dataset_epoch','activation_id','capabilities'})
        self.assertEqual(info['service'],'process-runtime')
        changed=self.owner('store.describe'); changed['expected_store']['dataset_epoch']=str(uuid.uuid4())
        with self.assertRaises(DomainError): self.invoke(changed)
        fabricated=self.owner('store.describe'); fabricated['subject_id']='test-subject'
        with self.assertRaises(DomainError): validate_owner(fabricated)
        from process_runtime.authority import DenyAllVerifier
        self.runtime.verifier=DenyAllVerifier()
        with self.assertRaises(DomainError) as caught: self.runtime.owner_query(self.owner('store.describe'))
        self.assertEqual(caught.exception.code,'unauthenticated')

    def test_retire_then_consume_is_blocked_and_original_receipt_survives_restart(self):
        handoff=self.handoff(); command=self.retirement(handoff,'retire-1')
        first=self.invoke(command)
        self.assertEqual(first['result']['disposition'],'retired')
        with self.assertRaises(DomainError) as caught: self.command('handoff.consume',handoff,None)
        self.assertEqual(caught.exception.code,'not_ready')
        changed=deepcopy(handoff); changed['inputs']['number']=9
        with self.assertRaises(DomainError) as caught: self.command('handoff.consume',changed,None)
        self.assertEqual(caught.exception.code,'idempotency_conflict')
        self.store.close(); self.store=SQLiteStore(self.path)
        self.runtime.store=self.store
        self.assertEqual(self.invoke(command),{**first,'duplicate':True})
        run_id=stable_id('handoff-',{'source':handoff['source'],'event_id':handoff['event_id']})
        self.assertIsNone(self.store.get(K.PROCESS_RUN,run_id))
        changed_cmd=deepcopy(command); changed_cmd['payload']['payload_digest']='b'*64
        with self.assertRaises(DomainError): self.invoke(changed_cmd)

    def test_consume_then_retire_returns_original_run_never_an_unadmitted_receipt(self):
        handoff=self.handoff(); admitted=self.command('handoff.consume',handoff,None)
        result=self.invoke(self.retirement(handoff))['result']
        self.assertEqual(result['disposition'],'admitted')
        self.assertEqual(result['run_id'],admitted['result']['run_id'])
        self.assertEqual(result['pin'],self.pin)
        key=stable_id('inbox-',{'source':handoff['source'],'event_id':handoff['event_id']})
        with self.store.transaction() as tx: self.assertIsNone(tx.retirement(key))

    def test_owner_cancel_exact_retry_survives_restart_and_does_not_rebase(self):
        command=self.owner('run.cancel',{'run_id':'run-1','expected_run_version':1,'reason':'reviewed disposition'},'owner-cancel')
        first=self.invoke(command)
        self.assertEqual(first['result']['state'],'cancelled')
        self.store.close();self.store=SQLiteStore(self.path);self.runtime.store=self.store
        self.assertEqual(self.invoke(command),{**first,'duplicate':True})
        fresh=deepcopy(command);fresh['request_id']='new-cancel'
        with self.assertRaises(DomainError):self.invoke(fresh)
        from process_runtime_client.owner import validate_owner_wire
        validate_owner_wire(command,'command');validate_owner_wire(first,'result')

    def test_owner_handoff_consume_and_retirement_share_the_same_atomic_slot(self):
        first_handoff=self.handoff('bound-admitted')
        consume=self.owner('handoff.consume',first_handoff,'bound-consume')
        first=self.invoke(consume)
        self.assertEqual(self.invoke(consume),{**first,'duplicate':True})
        retired=self.invoke(self.retirement(first_handoff))['result']
        self.assertEqual(retired['disposition'],'admitted')
        self.assertEqual(retired['run_id'],first['result']['run_id'])
        second_handoff=self.handoff('bound-retired')
        self.invoke(self.retirement(second_handoff))
        with self.assertRaises(DomainError) as caught:self.invoke(self.owner('handoff.consume',second_handoff))
        self.assertEqual(caught.exception.code,'not_ready')
        from process_runtime_client.owner import validate_owner_wire
        validate_owner_wire(first,'result')

    def test_bound_handoff_publishes_only_postcommit_wakeup_hints(self):
        observed=[]
        store=self.store
        class Bus:
            def notify(self,sequence):
                self_run=stable_id('handoff-',{'source':'service://source-store','event_id':'owner-wakeup'})
                observed.append((sequence,store.get(K.PROCESS_RUN,self_run) is not None))
        self.runtime.wakeups=Bus()
        self.invoke(self.owner('handoff.consume',self.handoff('owner-wakeup')))
        self.assertTrue(observed);self.assertTrue(all(committed for _,committed in observed))
        self.assertEqual(max(sequence for sequence,_ in observed),store.event_high_watermark())

    def test_equal_run_and_process_ids_in_another_dataset_cannot_receive_bound_mutations(self):
        other=OwnerRuntimeTests('test_owner_identity_is_exact_bound_closed_and_receiver_authorized');other.setUp()
        try:
            self.assertEqual(other.pin,self.pin)
            cancel=self.owner('run.cancel',{'run_id':'run-1','expected_run_version':1,'reason':'exact original owner'})
            consume=self.owner('handoff.consume',self.handoff('substituted-owner'))
            for command in (cancel,consume):
                with self.assertRaises(DomainError) as caught:other.invoke(command)
                self.assertEqual(caught.exception.code,'identity_mismatch')
            self.assertEqual(other.query('run.get',{'run_id':'run-1'})['state'],'pending')
            key=stable_id('inbox-',{'source':consume['payload']['source'],'event_id':consume['payload']['event_id']})
            self.assertIsNone(other.store.get(K.INBOX,key))
            self.assertEqual(self.query('run.get',{'run_id':'run-1'})['state'],'pending')
        finally:other.tearDown()

    def test_bound_handoff_preserves_public_large_payload_contract_without_truncation(self):
        event=self.handoff('large-owner-envelope');event['inputs']={'message':'x'*100000}
        request=self.owner('handoff.consume',event)
        snapshot=validate_owner(request)
        self.assertGreater(len(snapshot.text.encode()),65536)
        self.assertEqual(snapshot.value['payload'],event)
        from process_runtime_client.owner import validate_owner_wire
        validate_owner_wire(request,'command')

    def inspect(self,event):
        return self.invoke(self.owner('handoff.inspect',{'source':event['source'],'event_id':event['event_id'],'payload_digest':Snapshot.of(event).digest}))

    def test_handoff_inspection_is_readonly_absence_not_a_retirement_barrier(self):
        event=self.handoff('inspect-first');before=self.store.event_high_watermark()
        absent=self.inspect(event)
        self.assertEqual(absent['data']['disposition'],'not_admitted')
        self.assertNotIn('retirement_id',absent['data'])
        self.assertEqual(before,self.store.event_high_watermark())
        key=stable_id('inbox-',{'source':event['source'],'event_id':event['event_id']})
        with self.store.transaction() as tx:
            self.assertIsNone(tx.get(K.INBOX,key));self.assertIsNone(tx.retirement(key))
        consumed=self.invoke(self.owner('handoff.consume',event))
        self.assertEqual(self.inspect(event)['data']['run_id'],consumed['result']['run_id'])
        from process_runtime_client.owner import validate_owner_wire
        validate_owner_wire(absent,'query_result')

    def test_legacy_handoff_inspection_recovers_canonical_run_without_rewriting_receipt(self):
        event=self.handoff('legacy-inspect');command=self.envelope('handoff.consume',event,None,'legacy-admit')
        original=self.runtime.execute(command)
        observed=self.inspect(event)['data']
        self.assertEqual(observed['disposition'],'admitted');self.assertEqual(observed['run_id'],original['result']['run_id'])
        self.assertEqual(observed['pin'],self.pin)
        self.assertEqual(self.runtime.execute(command),{**original,'duplicate':True})
        changed={**event,'inputs':{'number':99}}
        with self.assertRaises(DomainError) as caught:self.inspect(changed)
        self.assertEqual(caught.exception.code,'idempotency_conflict')

    def test_retired_inspection_stays_not_admitted_and_requires_exact_content(self):
        event=self.handoff('inspect-retired');receipt=self.invoke(self.retirement(event))
        observed=self.inspect(event)['data']
        self.assertEqual(observed['disposition'],'not_admitted');self.assertNotIn('retirement_id',observed)
        self.assertEqual(self.invoke(self.retirement(event))['result'],receipt['result'])
        changed={**event,'inputs':{'number':99}}
        with self.assertRaises(DomainError):self.inspect(changed)

    def test_inspection_default_deny_and_other_dataset_pin_are_enforced(self):
        event=self.handoff('private-inspection');query=self.owner('handoff.inspect',{'source':event['source'],'event_id':event['event_id'],'payload_digest':Snapshot.of(event).digest})
        from process_runtime.authority import DenyAllVerifier
        self.runtime.verifier=DenyAllVerifier()
        with self.assertRaises(DomainError) as caught:self.runtime.owner_query(query)
        self.assertEqual(caught.exception.code,'unauthenticated')
        query['expected_store']=dict(query['expected_store'],store_id=str(uuid.uuid4()))
        with self.assertRaises(DomainError) as caught:self.invoke(query)
        self.assertEqual(caught.exception.code,'identity_mismatch')

    def test_inspection_rejects_hash_valid_run_that_lost_original_pin_binding(self):
        event=self.handoff('inspect-binding');admitted=self.invoke(self.owner('handoff.consume',event))
        record=self.store.get(K.PROCESS_RUN,admitted['result']['run_id']);value=record.value.value
        value['pin']={**value['pin'],'compilation_hash':'b'*64};snapshot=Snapshot.of(value)
        self.store._db().execute('UPDATE process_run SET body=?,body_hash=? WHERE id=?',(snapshot.text,snapshot.digest,record.record_id))
        with self.assertRaises(DomainError) as caught:self.inspect(event)
        self.assertEqual(caught.exception.code,'storage_unavailable')

    def test_concurrent_consume_and_retire_have_one_atomic_disposition(self):
        # One Runtime writer serializes transactions; race both entry points with
        # real independently verified envelopes rather than altering DB internals.
        self.runtime.verifier=LocalDevUntrustedVerifier('test-subject')
        for n in range(12):
            handoff=self.handoff('race-'+str(n)); retire=self.retirement(handoff)
            consume=self.envelope('handoff.consume',handoff,None)
            barrier=threading.Barrier(2)
            def execute(value, owner):
                snapshot=Snapshot.of(value)
                evidence=local_dev_envelope(snapshot,now_ms=self.now[0],session_id='1'*32,nonce=uuid.uuid4().hex[:24])
                barrier.wait()
                try: return (self.runtime.owner_execute if owner else self.runtime.execute)(value,evidence)
                except DomainError as exc: return exc.code
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                left=pool.submit(execute,consume,False); right=pool.submit(execute,retire,True)
                consumed,retired=left.result(),right.result()
            disposition=retired['result']['disposition']
            if disposition=='retired': self.assertEqual(consumed,'not_ready')
            else: self.assertEqual(retired['result']['run_id'],consumed['result']['run_id'])
            key=stable_id('inbox-',{'source':handoff['source'],'event_id':handoff['event_id']})
            with self.store.transaction() as tx:
                self.assertNotEqual(tx.get(K.INBOX,key) is None, tx.retirement(key) is None)

    def settlement(self):
        run=self.query('run.get',{'run_id':'run-1'})
        return self.invoke(self.owner('run.effect-settlement',{'run_id':'run-1','expected_run_version':run['version']}))['data']

    def test_cancelled_run_with_unknown_external_effect_is_not_settled(self):
        claim=self.claim(); binding=self.binding(claim)
        effect=self.command('executor.effect.intent',{**binding,'effect_name':'send','integration':'matrix',
             'request_digest':'b'*64,'provider_idempotent':True},self.step()['version'])['result']['effect_id']
        self.command('executor.effect.dispatch',{**binding,'effect_id':effect},self.step()['version'])
        run=self.query('run.get',{'run_id':'run-1'})
        self.command('run.cancel',{'run_id':'run-1','reason':'reviewed cancellation'},run['version'])
        data=self.settlement()
        self.assertTrue(data['complete']); self.assertFalse(data['settled'])
        self.assertEqual(data['effects'][0]['state'],'unknown')
        self.assertEqual(data['cursor'],data['high_watermark'])
        self.command('effect.resolve',{'effect_id':effect,'outcome':'failed','provider_reference':'provider-result',
           'observation_digest':'c'*64,'reason':'confirmed non-delivery'},data['effects'][0]['version'])
        self.assertTrue(self.settlement()['settled'])

    def test_settlement_enumerates_prior_attempts_and_effects_and_rejects_stale_version(self):
        first=self.claim(); binding=self.binding(first)
        effect=self.command('executor.effect.intent',{**binding,'effect_name':'send','integration':'matrix',
            'request_digest':'b'*64,'provider_idempotent':True},self.step()['version'])['result']['effect_id']
        self.command('executor.release',{**binding,'reason':'not dispatched'},self.step()['version'])
        second=self.claim()
        self.complete(second,{'answer':14})
        consumer=self.claim('a-consumer'); self.complete(consumer,{'done':True})
        data=self.settlement()
        self.assertEqual(data['attempt_count'],3); self.assertEqual(data['effect_count'],1)
        self.assertEqual({a['attempt_id'] for a in data['attempts']},{first['result']['attempt_id'],second['result']['attempt_id'],consumer['result']['attempt_id']})
        self.assertEqual(data['effects'][0]['effect_id'],effect)
        self.assertTrue(data['settled'])
        stale=self.owner('run.effect-settlement',{'run_id':'run-1','expected_run_version':1})
        with self.assertRaises(DomainError) as caught: self.invoke(stale)
        self.assertEqual(caught.exception.code,'version_conflict')
        partial=self.owner('run.effect-settlement',{'run_id':'run-1','expected_run_version':data['run']['version'],'limit':1})
        with self.assertRaises(DomainError): validate_owner(partial)

    def test_settlement_crosses_storage_pages_and_refuses_missing_history(self):
        claim=self.claim(); binding=self.binding(claim)
        effect=self.command('executor.effect.intent',{**binding,'effect_name':'send','integration':'matrix',
            'request_digest':'b'*64,'provider_idempotent':True},self.step()['version'])['result']['effect_id']
        original=self.store.get(K.EFFECT,effect).value.value
        step_version=self.step()['version']
        with self.store.transaction() as tx:
            for n in range(1001):
                value={**original,'effect_id':'effect-page-'+str(n),'effect_name':'page-'+str(n)}
                tx.insert(Record(K.EFFECT,value['effect_id'],1,Snapshot.of(value)))
                self.runtime._event(tx,'effect.intent',{'resource':'runs/run-1/steps/z-source','request_id':'page-'+str(n)},
                                    step_version,self.now[0],value,'local_dev_untrusted')
        run=self.query('run.get',{'run_id':'run-1'})
        self.command('run.cancel',{'run_id':'run-1','reason':'no dispatched effects'},run['version'])
        data=self.settlement()
        self.assertEqual(data['effect_count'],1002);self.assertTrue(data['settled'])
        # A self-consistent hash alone cannot make deleted history complete.
        self.store._db().execute('DELETE FROM attempt WHERE id=?',(claim['result']['attempt_id'],))
        with self.assertRaises(DomainError) as caught: self.settlement()
        self.assertEqual(caught.exception.code,'storage_unavailable')

    def unresolved_effect(self):
        claim=self.claim();binding=self.binding(claim)
        effect=self.command('executor.effect.intent',{**binding,'effect_name':'send','integration':'matrix',
            'request_digest':'b'*64,'provider_idempotent':True},self.step()['version'])['result']['effect_id']
        self.command('executor.effect.dispatch',{**binding,'effect_id':effect},self.step()['version'])
        run=self.query('run.get',{'run_id':'run-1'})
        self.command('run.cancel',{'run_id':'run-1','reason':'fault qualification'},run['version'])
        self.assertFalse(self.settlement()['settled'])
        return effect

    def test_missing_effect_row_cannot_turn_unknown_delivery_into_settled_proof(self):
        effect=self.unresolved_effect()
        self.store._db().execute('DELETE FROM external_effect WHERE id=?',(effect,))
        with self.assertRaises(DomainError) as caught:self.settlement()
        self.assertEqual(caught.exception.code,'storage_unavailable')

    def test_hash_valid_effect_state_regression_cannot_override_immutable_history(self):
        effect=self.unresolved_effect()
        record=self.store.get(K.EFFECT,effect)
        changed=Snapshot.of({**record.value.value,'state':'intent'})
        self.store._db().execute('UPDATE external_effect SET body=?,body_hash=? WHERE id=?',(changed.text,changed.digest,effect))
        with self.assertRaises(DomainError) as caught:self.settlement()
        self.assertEqual(caught.exception.code,'storage_unavailable')

    def test_failed_attempt_effect_remains_unresolved_after_run_cancellation(self):
        claim=self.claim();binding=self.binding(claim)
        effect=self.command('executor.effect.intent',{**binding,'effect_name':'send','integration':'matrix',
            'request_digest':'b'*64,'provider_idempotent':True},self.step()['version'])['result']['effect_id']
        self.command('executor.effect.dispatch',{**binding,'effect_id':effect},self.step()['version'])
        self.command('executor.fail',{**binding,'reason':'provider unavailable','retryable':True},self.step()['version'])
        run=self.query('run.get',{'run_id':'run-1'})
        self.command('run.cancel',{'run_id':'run-1','reason':'retain unresolved failed Attempt'},run['version'])
        data=self.settlement()
        self.assertFalse(data['settled']);self.assertEqual(data['effects'][0]['state'],'dispatched')

    def test_empty_descendant_has_fresh_ownership_persisted_ancestry_and_no_owned_records(self):
        source=self.expected.copy();self.store.close()
        admin=SQLiteStore(self.path,_identity_admin=True)
        destination=self.path.with_name('library-clone.db')
        report=admin.identity_descendant(destination);admin.close()
        self.store=SQLiteStore(self.path,identity_mode='required');self.runtime.store=self.store
        self.assertEqual(self.query('run.get',{'run_id':'run-1'})['state'],'pending')
        clone=SQLiteStore(destination,identity_mode='required')
        try:
            with clone.transaction() as tx:
                info=tx.store_info('clone-describe')
                self.assertNotEqual(info['store_id'],source['store_id'])
                self.assertNotEqual(info['dataset_epoch'],source['dataset_epoch'])
                self.assertEqual(tx.scan(K.PROCESS_RUN,limit=100),())
                self.assertEqual(tx.scan(K.INBOX,limit=100),())
                self.assertEqual(tx.scan(K.OUTBOX,limit=100),())
                self.assertEqual(tx.scan(K.ACTOR,limit=100),())
                self.assertEqual(clone._db().execute('SELECT COUNT(*) FROM request_results').fetchone()[0],0)
                self.assertEqual(clone._db().execute('SELECT COUNT(*) FROM replay_admissions').fetchone()[0],0)
                self.assertIsNone(tx.get(K.PROCESS_VERSION,self.pin['process_version']))
                self.assertEqual(tx.scan(K.PROCESS_DEFINITION,limit=100),())
                self.assertEqual(tx.scan(K.ARTIFACT,limit=100),())
                ancestry=json.loads(clone._db().execute('SELECT body FROM owner_ancestry WHERE singleton=1').fetchone()[0])
                self.assertEqual(ancestry['source_store_id'],source['store_id'])
                self.assertEqual(ancestry['source_dataset_epoch'],source['dataset_epoch'])
                with self.assertRaises(sqlite3.IntegrityError):clone._db().execute('DELETE FROM owner_ancestry')
            self.assertEqual(clone.event_high_watermark(),0)
            self.assertNotEqual(report['store_id'],source['store_id'])
        finally:
            clone.close()


if __name__=='__main__': unittest.main()

class OwnerWireTests(unittest.TestCase):
    def setUp(self):
        from process_runtime.http_api import make_server
        from process_runtime_client import LocalDevAuthority
        from process_runtime_client.owner import OwnerRuntimeClient
        self.temp=tempfile.TemporaryDirectory()
        self.store=SQLiteStore(Path(self.temp.name)/'runtime.db',identity_mode='required')
        self.runtime=Runtime(self.store,verifier=LocalDevUntrustedVerifier('wire-subject'),environment='test',allow_local_dev_untrusted=True)
        self.server=make_server(self.runtime)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        self.client=OwnerRuntimeClient('http://127.0.0.1:'+str(self.server.server_port),authority=LocalDevAuthority(environment='test'))

    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.thread.join();self.store.close();self.temp.cleanup()

    def test_producer_consumer_http_identity_retirement_and_exact_retry(self):
        info=self.client.describe_store(request_id='identity-wire')
        expected={k:info[k] for k in ('store_id','dataset_epoch')}
        command={'schema':'owner.runtime-command.v1','operation':'handoff.retire','request_id':'retire-wire','expected_store':expected,
                 'payload':{'source':'service://store','event_id':'event','payload_digest':'a'*64}}
        first=self.client.retire_handoff(command)
        self.assertEqual(first['result']['disposition'],'retired')
        self.assertEqual(self.client.retire_handoff(command),{**first,'duplicate':True})
        from process_runtime_client import RuntimeClientError
        wrong={**expected,'dataset_epoch':str(uuid.uuid4())}
        with self.assertRaises(RuntimeClientError) as caught:
            self.client.describe_store(request_id='wrong-store',expected_store=wrong)
        self.assertEqual(caught.exception.code,'identity_mismatch')
        self.assertFalse(caught.exception.uncertain)
        from process_runtime_client.client import validate_wire
        with self.assertRaises(RuntimeClientError): validate_wire(command,'command')

    def test_ambiguous_retirement_http_response_recovers_original_exact_result(self):
        import time
        from process_runtime_client import RuntimeClientError
        info=self.client.describe_store(request_id='before-loss')
        command={'schema':'owner.runtime-command.v1','operation':'handoff.retire','request_id':'lost-ack',
                 'expected_store':{k:info[k] for k in ('store_id','dataset_epoch')},
                 'payload':{'source':'service','event_id':'lost','payload_digest':'b'*64}}
        original=self.runtime.owner_execute;delay=[True]
        def delayed(body,evidence):
            value=original(body,evidence)
            if delay[0]: delay[0]=False;time.sleep(.1)
            return value
        self.runtime.owner_execute=delayed
        self.client.timeout=.02
        with self.assertRaises(RuntimeClientError) as caught: self.client.retire_handoff(command)
        self.assertTrue(caught.exception.uncertain)
        self.client.timeout=2
        response=self.client.retire_handoff(command)
        self.assertTrue(response['duplicate'])
        self.assertEqual(response['result']['retirement_id'],stable_id('retired-',command['payload']))

    def test_complete_settlement_crosses_the_wire_with_all_prior_attempts(self):
        from process_runtime_client import LocalDevAuthority, RuntimeClient
        from process_runtime_client.client import command_envelope
        client=RuntimeClient(self.client.endpoint,authority=LocalDevAuthority(environment='test'))
        def command(op,payload,version):
            return client.execute(command_envelope(op,request_id=str(uuid.uuid4()),expected_version=version,payload=payload))
        draft=test_application.draft()
        command('process.draft.put',{'draft':draft,'provenance':{'source_id':'source','media_type':'application/json',
                 'content_hash':Snapshot.of(draft).digest,'parser':'json-v1','uncertainties':[]}},None)
        pin=command('process.publish',{'process_id':draft['process_id'],'draft_revision':1,'version_id':'v1'},1)['result']['pin']
        command('run.create',{'run_id':'wire-run','pin':pin,'inputs':{'number':1}},None)
        info=self.client.describe_store(request_id='wire-store')
        value=self.client.effect_settlement({'schema':'owner.runtime-query.v1','request_id':'whole-run','operation':'run.effect-settlement',
                'expected_store':{k:info[k] for k in ('store_id','dataset_epoch')},'payload':{'run_id':'wire-run','expected_run_version':1}})
        self.assertTrue(value['data']['complete']);self.assertFalse(value['data']['settled'])
        self.assertEqual(value['data']['attempt_count'],0)
        self.assertEqual(len(value['data']['steps']),2)

    def test_portable_schema_matches_producer_and_rejects_fabricated_claims(self):
        from process_runtime.owner_contracts import schema_bundle
        from process_runtime_client.owner import SCHEMA,validate_owner_wire
        from process_runtime_client import RuntimeClientError
        root=Path(__file__).resolve().parents[1]
        self.assertEqual(SCHEMA,schema_bundle())
        self.assertEqual(json.loads((root/'contracts/owner-runtime-v1.schema.json').read_text()),SCHEMA)
        value={'schema':'owner.store-query.v1','request_id':'describe','operation':'store.describe','expected_store':None}
        validate_owner(value);validate_owner_wire(value,'store_query')
        for key,item in (('complete',True),('subject','attacker'),('store_id',str(uuid.uuid4()))):
            with self.assertRaises(DomainError): validate_owner({**value,key:item})
            with self.assertRaises(RuntimeClientError): validate_owner_wire({**value,key:item},'store_query')
