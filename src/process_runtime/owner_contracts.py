"""Explicit owner foundation protocols; runtime.v1 remains a closed contract."""
from process_runtime_client.client import RuntimeClientError
from process_runtime_client.version_details_contract import QUERY_SCHEMA as VERSION_DETAILS_SCHEMA, validate_wire as validate_details

from .domain import DomainError, Snapshot, digest, identifier, positive
from .store_identity import uuid_text

STORE_SCHEMA = "owner.store-query.v1"
COMMAND_SCHEMA = "owner.runtime-command.v1"
QUERY_SCHEMA = "owner.runtime-query.v1"
SCHEMAS = (STORE_SCHEMA, COMMAND_SCHEMA, QUERY_SCHEMA, VERSION_DETAILS_SCHEMA)
ERROR_CODES = ("identity_required", "identity_mismatch", "handoff_retired")


def validate(value):
    if type(value) is dict and value.get("schema") == VERSION_DETAILS_SCHEMA:
        snapshot = Snapshot.of(value)
        try:
            if len(snapshot.text.encode()) > 65536:
                raise ValueError("bounds")
            validate_details(snapshot.value, "query")
        except (RuntimeClientError, ValueError) as exc:
            raise DomainError("malformed_request", "Invalid exact Runtime version-detail request") from exc
        return snapshot
    try:
        if type(value) is not dict or value.get("schema") not in SCHEMAS:
            raise ValueError("schema")
        store_query = value["schema"] == STORE_SCHEMA
        required = {"schema", "request_id", "operation", "expected_store"}
        if not store_query:
            required.add("payload")
        if set(value) != required:
            raise ValueError("fields")
        identifier(value["request_id"])
        expected = value["expected_store"]
        if expected is None:
            if not store_query:
                raise ValueError("expected store")
        elif (type(expected) is not dict or set(expected) != {"store_id", "dataset_epoch"}
              or any(not uuid_text(expected[k]) for k in expected)):
            raise ValueError("expected store")
        if store_query:
            if value["operation"] != "store.describe":
                raise ValueError("operation")
        elif value["schema"] == COMMAND_SCHEMA:
            p = value["payload"]
            if type(p) is not dict:
                raise ValueError("payload")
            if value["operation"] == "handoff.retire":
                if set(p) != {"source", "event_id", "payload_digest"}:
                    raise ValueError("retirement")
                if type(p["source"]) is not str or not 1 <= len(p["source"]) <= 4096:
                    raise ValueError("source")
                identifier(p["event_id"]); digest(p["payload_digest"])
            elif value["operation"] == "run.cancel":
                if set(p) != {"run_id", "expected_run_version", "reason"} or type(p["reason"]) is not str or not 1 <= len(p["reason"]) <= 4096:
                    raise ValueError("cancellation")
                identifier(p["run_id"]); positive(p["expected_run_version"], "run version")
            elif value["operation"] == "handoff.consume":
                from .contracts import COMMANDS, StrictValidator
                if not StrictValidator(COMMANDS["handoff.consume"]).is_valid(p):
                    raise ValueError("handoff")
            else:
                raise ValueError("operation")
        else:
            p = value["payload"]
            if value["operation"] == "handoff.inspect":
                if type(p) is not dict or set(p) != {"source", "event_id", "payload_digest"}:
                    raise ValueError("inspection")
                if type(p["source"]) is not str or not 1 <= len(p["source"]) <= 4096:
                    raise ValueError("source")
                identifier(p["event_id"]); digest(p["payload_digest"])
            elif value["operation"] in ("version.graph", "run.observation"):
                from .contracts import PIN, StrictValidator
                fields = {"pin"} if value["operation"] == "version.graph" else {"pin", "run_id", "expected_run_version"}
                if type(p) is not dict or set(p) != fields or not StrictValidator(PIN).is_valid(p["pin"]):
                    raise ValueError("observation")
                if value["operation"] == "run.observation":
                    identifier(p["run_id"])
                    if p["expected_run_version"] is not None: positive(p["expected_run_version"], "run version")
            else:
                if (value["operation"] != "run.effect-settlement" or type(p) is not dict
                        or set(p) != {"run_id", "expected_run_version"}):
                    raise ValueError("settlement")
                identifier(p["run_id"]); positive(p["expected_run_version"], "run version")
        snapshot = Snapshot.of(value)
        from .contracts import MAX_REQUEST_BYTES
        limit = MAX_REQUEST_BYTES if value["operation"] == "handoff.consume" else 65536
        if len(snapshot.text.encode()) > limit:
            raise ValueError("bounds")
        return snapshot
    except (ValueError, TypeError, KeyError) as exc:
        raise DomainError("malformed_request", "Invalid owner foundation request") from exc


def schema_bundle():
    """Portable closed schemas, distributed beside (not inside) runtime.v1."""
    from .contracts import ID, HASH, TEXT, PIN, ERROR_CODES as V1_ERRORS, obj
    uid = {'type':'string','pattern':'^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}(?![\\s\\S])'}
    number = {'type':'integer','minimum':0}
    version = {'type':'integer','minimum':1}
    expected = obj({'store_id':uid,'dataset_epoch':uid})
    store = obj({**expected['properties'],'activation_id':uid})
    common = {'request_id':ID,'operation':{'const':'store.describe'},'expected_store':{'oneOf':[expected,{'type':'null'}]}}
    store_query = obj({'schema':{'const':STORE_SCHEMA},**common})
    retire_payload = obj({'source':TEXT,'event_id':ID,'payload_digest':HASH})
    retire = obj({'schema':{'const':COMMAND_SCHEMA},'request_id':ID,'operation':{'const':'handoff.retire'},
                  'expected_store':expected,'payload':retire_payload})
    cancel = obj({'schema':{'const':COMMAND_SCHEMA},'request_id':ID,'operation':{'const':'run.cancel'},
                  'expected_store':expected,'payload':obj({'run_id':ID,'expected_run_version':version,'reason':TEXT})})
    from .contracts import COMMANDS
    consume = obj({'schema':{'const':COMMAND_SCHEMA},'request_id':ID,'operation':{'const':'handoff.consume'},
                   'expected_store':expected,'payload':COMMANDS['handoff.consume']})
    settlement = obj({'schema':{'const':QUERY_SCHEMA},'request_id':ID,'operation':{'const':'run.effect-settlement'},
                      'expected_store':expected,'payload':obj({'run_id':ID,'expected_run_version':version})})
    inspect = obj({'schema':{'const':QUERY_SCHEMA},'request_id':ID,'operation':{'const':'handoff.inspect'},
                   'expected_store':expected,'payload':retire_payload})
    store_info = obj({'schema':{'const':'owner.store-info.v1'},'request_id':ID,'service':{'const':'process-runtime'},
                      **store['properties'],'capabilities':{'type':'array','uniqueItems':True,'items':TEXT}})
    retirement_base = {**retire_payload['properties'],'store':store}
    admitted = obj({**retirement_base,'disposition':{'const':'admitted'},'run_id':ID,'run_version':version,'pin':PIN})
    retired = obj({**retirement_base,'disposition':{'const':'retired'},'retirement_id':ID,'retired_at_ms':version,'subject_id':ID})
    result = obj({'schema':{'const':'owner.runtime-result.v1'},'request_id':ID,'operation':{'const':'handoff.retire'},
                  'duplicate':{'type':'boolean'},'result':{'oneOf':[admitted,retired]}})
    cancellation_result = obj({'schema':{'const':'owner.runtime-result.v1'},'request_id':ID,'operation':{'const':'run.cancel'},
                  'duplicate':{'type':'boolean'},'result':obj({'store':store,'run_id':ID,'run_version':version,'state':{'const':'cancelled'},'pin':PIN})})
    consume_result = obj({'schema':{'const':'owner.runtime-result.v1'},'request_id':ID,'operation':{'const':'handoff.consume'},
                  'duplicate':{'type':'boolean'},'result':obj({'store':store,'run_id':ID,'run_version':version,
                  'state':{'enum':['pending','running','blocked','succeeded','failed','cancelled']},'pin':PIN,'source_event_id':ID})})
    step = obj({'step_id':ID,'version':version,'state':{'enum':['waiting','ready','running','blocked','succeeded','failed','cancelled']},
                'attempt_id':{'oneOf':[ID,{'type':'null'}]},'attempt_count':number,'fence':number})
    attempt = obj({'attempt_id':ID,'run_id':ID,'step_id':ID,'version':version,'ordinal':version,
                   'state':{'enum':['active','succeeded','failed','released','expired','cancelled']},'fence':version,'actor_id':ID,
                   'receipt':{'oneOf':[obj({'receipt_id':ID,'digest':HASH}),{'type':'null'}]},'record_digest':HASH})
    effect = obj({'effect_id':ID,'run_id':ID,'step_id':ID,'attempt_id':ID,'fence':version,'version':version,
                  'state':{'enum':['intent','dispatched','acknowledged','succeeded','failed','unknown']},'integration':ID,
                  'request_digest':HASH,'provider_reference':{'oneOf':[TEXT,{'type':'null'}]},
                  'observation_digest':{'oneOf':[HASH,{'type':'null'}]},'record_digest':HASH})
    blocker = obj({'kind':{'enum':['run','attempt','effect']},'id':ID,
                   'reason':{'enum':['not_terminal','unresolved_external_outcome']}})
    def array(item): return {'type':'array','maxItems':10000,'items':item}
    data = obj({'store':store,'run':obj({'run_id':ID,'version':version,'state':{'enum':['pending','running','blocked','succeeded','failed','cancelled']},'pin':PIN}),
                'steps':array(step),'attempts':array(attempt),'effects':array(effect),'complete':{'const':True},
                'settled':{'type':'boolean'},'blockers':array(blocker),'attempt_count':number,'effect_count':number,
                'effect_inventory_digest':HASH,
                'cursor':number,'high_watermark':number})
    query_result = obj({'schema':{'const':'owner.runtime-query-result.v1'},'request_id':ID,
                        'operation':{'const':'run.effect-settlement'},'data':data})
    inspected_common = {**retire_payload['properties'],'store':store}
    inspected = obj({'schema':{'const':'owner.runtime-query-result.v1'},'request_id':ID,
                     'operation':{'const':'handoff.inspect'},'data':{'oneOf':[
                     obj({**inspected_common,'disposition':{'const':'admitted'},'run_id':ID,'run_version':version,'pin':PIN}),
                     obj({**inspected_common,'disposition':{'const':'not_admitted'}})]}})
    graph_node = obj({'step_id':ID,'depends_on':{'type':'array','uniqueItems':True,'maxItems':1000,'items':ID}})
    graph = obj({'schema':{'const':'runtime.execution-graph.v1'},'nodes':{'type':'array','minItems':1,'maxItems':1000,'items':graph_node},
                 'roots':{'type':'array','uniqueItems':True,'maxItems':1000,'items':ID},'topological_order':{'type':'array','uniqueItems':True,'maxItems':1000,'items':ID}})
    graph_query = obj({'schema':{'const':QUERY_SCHEMA},'request_id':ID,'operation':{'const':'version.graph'},'expected_store':expected,'payload':obj({'pin':PIN})})
    observation_query = obj({'schema':{'const':QUERY_SCHEMA},'request_id':ID,'operation':{'const':'run.observation'},'expected_store':expected,
        'payload':obj({'pin':PIN,'run_id':ID,'expected_run_version':{'oneOf':[version,{'type':'null'}]}})})
    graph_data = obj({'store':store,'observed_at_ms':version,'pin':PIN,'source_revision':version,'graph':graph,'graph_sha256':HASH})
    observation_data = obj({'store':store,'observed_at_ms':version,'pin':PIN,'run':obj({'run_id':ID,'version':version,'state':{'enum':['pending','running','blocked','succeeded','failed','cancelled']}}),
                            'steps':{'type':'array','minItems':1,'maxItems':1000,'items':step}})
    graph_result = obj({'schema':{'const':'owner.runtime-query-result.v1'},'request_id':ID,'operation':{'const':'version.graph'},'data':graph_data})
    observation_result = obj({'schema':{'const':'owner.runtime-query-result.v1'},'request_id':ID,'operation':{'const':'run.observation'},'data':observation_data})
    error = obj({'schema':{'const':'owner.runtime-error.v1'},'request_id':{'oneOf':[ID,{'type':'null'}]},
                 'code':{'enum':list(V1_ERRORS)+list(ERROR_CODES)},'detail':TEXT,'retryable':{'type':'boolean'}})
    return {'$schema':'https://json-schema.org/draft/2020-12/schema',
            '$id':'urn:zenith:process-runtime:owner-foundation:v1',
            '$defs':{'store_query':store_query,'query':{'oneOf':[settlement,inspect,graph_query,observation_query]},'command':{'oneOf':[retire,cancel,consume]},'store_info':store_info,
                     'result':{'oneOf':[result,cancellation_result,consume_result]},'query_result':{'oneOf':[query_result,inspected,graph_result,observation_result]},'error':error}}
