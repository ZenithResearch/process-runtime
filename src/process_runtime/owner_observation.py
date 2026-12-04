"""Dataset-bound topology/status reads; never return executable literals or values."""
from .domain import DomainError, Snapshot
from .ports import RecordKind as K


def observe(tx, query, info, now):
    from .application import load, step_key, expect
    p=query['payload'];version_record=load(tx,K.PROCESS_VERSION,p['pin']['process_version']);version=version_record.value.value
    if version.get('version')!=version_record.version:raise DomainError('storage_unavailable','Published version projection differs from its owner revision')
    if version['pin']!=p['pin'] or Snapshot.of(version['compiled']).digest!=p['pin']['compilation_hash'] or version['compiled']['process_id']!=p['pin']['process_id']:
        raise DomainError('storage_unavailable','Published version lost its exact compilation binding')
    data={'store':{k:info[k] for k in ('store_id','dataset_epoch','activation_id')},'observed_at_ms':now,'pin':p['pin']}
    specs={step['step_id']:step for step in version['compiled']['steps']}
    if len(specs)!=len(version['compiled']['steps']):raise DomainError('storage_unavailable','Compiled steps are ambiguous')
    if query['operation']=='version.graph':
        graph={'schema':'runtime.execution-graph.v1','nodes':[{'step_id':key,'depends_on':specs[key]['depends_on']} for key in sorted(specs)],
               'roots':version['compiled']['roots'],'topological_order':version['compiled']['topological_order']}
        data.update(source_revision=version['source_revision'],graph=graph,graph_sha256=Snapshot.of(graph).digest)
    else:
        run=load(tx,K.PROCESS_RUN,p['run_id'])
        if p['expected_run_version'] is not None:expect(run,p['expected_run_version'])
        if run.value.value.get('run_id')!=run.record_id or run.value.value.get('version')!=run.version:raise DomainError('storage_unavailable','Run projection differs from its owner record')
        if run.value.value['pin']!=p['pin']:raise DomainError('not_found','Run does not belong to the pinned version')
        records=[load(tx,K.STEP_RUN,step_key(run.record_id,key)) for key in sorted(specs)]
        steps=[record.value.value for record in records]
        if any(record.value.value.get('version')!=record.version or record.record_id!=step_key(run.record_id,record.value.value['step_id']) for record in records):raise DomainError('storage_unavailable','Step projection differs from its owner record')
        if len(steps)!=len(specs) or {s['step_id'] for s in steps}!=set(specs) or any(s['run_id']!=run.record_id for s in steps):raise DomainError('storage_unavailable','Run step inventory does not match its version')
        data.update(run={k:run.value.value[k] for k in ('run_id','version','state')},steps=[{k:s[k] for k in ('step_id','version','state','attempt_id','attempt_count','fence')} for s in sorted(steps,key=lambda x:x['step_id'])])
    result={'schema':'owner.runtime-query-result.v1','request_id':query['request_id'],'operation':query['operation'],'data':data}
    return result
