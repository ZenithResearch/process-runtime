"""Wire-only client for the independently provisioned Procedure v1 channel."""
import base64
import hashlib
import json
from urllib import error, request

from .client import MAX_RESPONSE_BYTES, RuntimeClient, RuntimeClientError
from .procedure_contract import validate_wire


class ProcedureClient(RuntimeClient):
    wire_version = 1
    validate_wire = staticmethod(validate_wire)

    def capabilities(self):
        call = request.Request(f"{self.endpoint}/v{self.wire_version}/procedures")
        return self._request(call, kind="capabilities")

    def execute(self, command, evidence=None):
        return self._send_procedure(command, evidence, command=True)

    def query(self, query, evidence=None):
        return self._send_procedure(query, evidence, command=False)

    @staticmethod
    def _response_bytes(response):
        raw = response.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ValueError("Procedure response exceeds supported bounds")
        return json.loads(raw)

    def _request(self, call, *, kind, body=None, command=False):
        try:
            with self.opener.open(call, timeout=self.timeout) as response:
                decoded = self.validate_wire(self._response_bytes(response), kind)
                if body is not None:
                    _associate(decoded, body, command=command)
                return decoded
        except error.HTTPError as exc:
            try:
                decoded = self.validate_wire(self._response_bytes(exc), "error")
                if decoded["request_id"] != (body["request_id"] if body is not None else None):
                    raise ValueError("Procedure error did not bind request")
            except (ValueError, UnicodeError, RuntimeClientError):
                raise RuntimeClientError("incompatible_version", uncertain=command) from None
            raise RuntimeClientError(decoded["code"], retryable=decoded["retryable"]) from None
        except (error.URLError, TimeoutError, OSError):
            raise RuntimeClientError("transport_unavailable", retryable=True, uncertain=command) from None
        except (ValueError, UnicodeError, RuntimeClientError):
            raise RuntimeClientError("incompatible_version", uncertain=command) from None

    def _send_procedure(self, body, evidence, *, command):
        kind, route, result = ("command", "commands", "command_result") if command else ("query", "queries", "query_result")
        body = json.loads(json.dumps(self.validate_wire(body, kind), allow_nan=False))
        if evidence is None:
            if self.authority is None:
                raise RuntimeClientError("unauthenticated")
            evidence = self.authority(json.loads(json.dumps(body)))
        if type(evidence) is not bytes:
            raise RuntimeClientError("unauthenticated")
        payload = {"schema": f"procedure.transport.v{self.wire_version}", "request": body,
                   "authority_base64": base64.b64encode(evidence).decode("ascii")}
        encoded = json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
        call = request.Request(f"{self.endpoint}/v{self.wire_version}/procedures/{route}", data=encoded,
                               headers={"Content-Type": "application/json"}, method="POST")
        return self._request(call, kind=result, body=body, command=command)


def _verify_file(ref, raw):
    if ref["byteLength"] != len(raw) or ref["sha256"] != hashlib.sha256(raw).hexdigest():
        raise ValueError("Procedure file digest differs from its immutable reference")


def _verify_projection(ref, value):
    raw = json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
    _verify_file(ref, raw)


def _associate(result, body, *, command):
    if any(result[key] != body[key] for key in ("request_id", "operation", "namespace")) or result["store"] != body["expected_store"]:
        raise ValueError("Procedure response does not match its owner request")
    operation, p = body["operation"], body["payload"]
    data = result["result" if command else "data"]
    if operation in ("procedure.publication.get", "procedure.publish"):
        binding = data["binding"]
        if any(binding[key] != p[key] for key in ("source_ref", "pin", "procedure_id")) or binding["namespace"] != body["namespace"]:
            raise ValueError("Procedure publication source or executable pin differs")
        if command and any(binding[key] != p[key] for key in ("draft_revision", "draft_sha256", "manifest", "manifest_input")):
            raise ValueError("Procedure publication does not bind the reviewed draft and manifest")
        _verify_projection(data["binding_ref"], data["jsonld"])
    elif operation == "procedure.source.get":
        if (data["source_ref"] != p["source_ref"] or data["source"]["namespace"] != body["namespace"]
                or data["source"]["procedure_id"] != p["procedure_id"]):
            raise ValueError("Procedure source result does not match the requested immutable revision")
        _verify_projection(data["source_ref"], data["jsonld"])
    elif operation == "procedure.file.get":
        if data["artifact"] != p["artifact"]:
            raise ValueError("Procedure file result does not identify the requested file")
        _verify_file(data["artifact"], base64.b64decode(data["content_base64"], validate=True))
    elif operation == "procedure.publication.list":
        if (data["source_ref"] != p["source_ref"] or data["procedure_id"] != p["procedure_id"]
                or len(data["rows"]) > p["limit"]):
            raise ValueError("Procedure publication page exceeds its exact requested scope")
        for row in data["rows"]:
            version = row["pin"]["process_version"]
            identity = f"urn:zenith:runtime:version:{result['store']['store_id']}:{version}:procedure-binding"
            if (row["binding_ref"]["id"], row["binding_ref"]["revisionId"]) != (identity, identity + ":v1"):
                raise ValueError("Procedure publication row does not bind its exact Runtime version")
    elif operation == "procedure.publication.eligibility":
        if any(data[key] != p[key] for key in ("procedure_id", "source_ref", "binding_ref", "pin")):
            raise ValueError("Procedure eligibility does not bind the requested source and executable")
    elif operation == "procedure.command.result.get":
        if data["status"] == "committed":
            original = data["original_result"]
            version = p["original_wire_version"]
            original_data = original["result"]
            original_source = original_data["binding"] if original["operation"] == "procedure.publish" else original_data
            source_id = f"urn:zenith:runtime:procedure:{result['store']['store_id']}:{result['namespace']}:{p['procedure_id']}"
            if (data["original_request_digest"] != p["original_request_digest"]
                    or original["schema"] != f"procedure.result.v{version}"
                    or original["operation"] != p["original_operation"]
                    or original["request_id"] != p["original_request_id"] or original["duplicate"]
                    or original["store"] != result["store"] or original["namespace"] != result["namespace"]
                    or original_source["procedure_id"] != p["procedure_id"]
                    or original_source["source_ref"]["id"] != source_id):
                raise ValueError("Procedure recovery does not bind the exact original result")
            if original["operation"] == "procedure.publish":
                _verify_projection(original["result"]["binding_ref"], original["result"]["jsonld"])
    elif command:
        if data["procedure_id"] != p["procedure_id"]:
            raise ValueError("Procedure source command result addresses a different source")
    elif (len(data["rows"]) > p["limit"] or operation == "procedure.source.history"
          and any(row["procedure_id"] != p["procedure_id"] for row in data["rows"])):
        raise ValueError("Procedure page exceeds its exact requested scope")
