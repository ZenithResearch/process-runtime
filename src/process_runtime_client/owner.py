"""Wire-only client for explicitly versioned owner foundation channels."""
import base64
from importlib.resources import files
import json
from urllib import error, request

from .client import RuntimeClient, RuntimeClientError, MAX_RESPONSE_BYTES, StrictValidator

SCHEMA = json.loads(files('process_runtime_client').joinpath('owner-runtime-v1.schema.json').read_text())


def validate_owner_wire(value, kind):
    if not StrictValidator({**SCHEMA,'$ref':'#/$defs/'+kind}).is_valid(value):
        raise RuntimeClientError('incompatible_version')
    return value


class OwnerRuntimeClient(RuntimeClient):
    def describe_store(self, *, request_id, expected_store=None, evidence=None):
        return self._owner_send('queries', {'schema':'owner.store-query.v1','request_id':request_id,
            'operation':'store.describe','expected_store':expected_store}, 'store_query', 'store_info', evidence)

    def retire_handoff(self, command, evidence=None):
        if type(command) is not dict or command.get("operation") != "handoff.retire":
            raise RuntimeClientError("incompatible_version")
        return self._owner_send('commands',command,'command','result',evidence)

    def consume_handoff(self, command, evidence=None):
        if type(command) is not dict or command.get("operation") != "handoff.consume":
            raise RuntimeClientError("incompatible_version")
        return self._owner_send('commands',command,'command','result',evidence)

    def cancel_run(self, command, evidence=None):
        if type(command) is not dict or command.get("operation") != "run.cancel":
            raise RuntimeClientError("incompatible_version")
        return self._owner_send('commands',command,'command','result',evidence)

    def effect_settlement(self, query, evidence=None):
        if type(query) is not dict or query.get("operation") != "run.effect-settlement":
            raise RuntimeClientError("incompatible_version")
        return self._owner_send('queries',query,'query','query_result',evidence)

    def inspect_handoff(self, query, evidence=None):
        if type(query) is not dict or query.get("operation") != "handoff.inspect":
            raise RuntimeClientError("incompatible_version")
        return self._owner_send('queries',query,'query','query_result',evidence)

    def _owner_send(self, path, body, kind, response_kind, evidence):
        # Copy the exact reviewed request before either signing or transport.
        body=json.loads(json.dumps(validate_owner_wire(body,kind),allow_nan=False))
        if evidence is None:
            if self.authority is None:
                raise RuntimeClientError('unauthenticated')
            evidence=self.authority(json.loads(json.dumps(body)))
        if type(evidence) is not bytes:
            raise RuntimeClientError('unauthenticated')
        payload=json.dumps({'schema':'runtime.transport.v1','request':body,
                           'authority_base64':base64.b64encode(evidence).decode()},allow_nan=False,separators=(',',':')).encode()
        route='/v1/store/queries' if kind=='store_query' else '/owner/v1/'+path
        call=request.Request(self.endpoint+route,data=payload,headers={'Content-Type':'application/json'},method='POST')
        try:
            with self.opener.open(call,timeout=self.timeout) as response:
                raw=response.read(MAX_RESPONSE_BYTES+1)
                if len(raw)>MAX_RESPONSE_BYTES:
                    raise ValueError('response bounds')
                value=validate_owner_wire(json.loads(raw),response_kind)
                if value['request_id']!=body['request_id'] or ('operation' in value and value['operation']!=body['operation']):
                    raise ValueError('response binding')
                expected=body['expected_store']
                observed=value if response_kind=='store_info' else value['result' if path=='commands' else 'data']['store']
                if expected is not None and any(observed[k]!=expected[k] for k in expected):
                    raise ValueError('response identity')
                return value
        except error.HTTPError as exc:
            try:
                value=validate_owner_wire(json.loads(exc.read(MAX_RESPONSE_BYTES+1)),'error')
                if value['request_id']!=body['request_id']:
                    raise ValueError('error binding')
            except Exception:
                raise RuntimeClientError('incompatible_version',uncertain=path=='commands') from None
            raise RuntimeClientError(value['code'],retryable=value['retryable']) from None
        except (error.URLError,TimeoutError,OSError):
            raise RuntimeClientError('transport_unavailable',retryable=True,uncertain=path=='commands') from None
        except (ValueError,UnicodeError,RuntimeClientError):
            raise RuntimeClientError('incompatible_version',uncertain=path=='commands') from None
