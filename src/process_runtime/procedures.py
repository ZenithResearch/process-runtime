"""Explicit Procedure source authority, independently versioned from Runtime v1."""
from __future__ import annotations

import base64
import hmac
import json
import re
import secrets
import time

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

from process_runtime_client.client import RuntimeClientError
from process_runtime_client.procedure_contract import resource_for, validate_wire
from process_runtime_client.procedure_v2_contract import (COMMANDS as V2_COMMANDS, QUERIES as V2_QUERIES,
                                                          validate_wire as validate_v2_wire)

from .application import Runtime, commit_publication, load, prepare_publication
from .authority import (DEFAULT_AUDIENCE, MAX_AUTHORITY_BYTES, MAX_CONTEXT_MS, PROCEDURE_OPCODES, PROCEDURE_V2_OPCODES,
                        PROCEDURE_V2_SCHEMAS,
                        PROCEDURE_COMMANDS as COMMANDS, PROCEDURE_QUERIES as QUERIES)
from .contracts import MAX_REQUEST_BYTES
from .domain import ArtifactRef, DomainError, Snapshot, digest, identifier
from .ports import RecordKind, RequestResult, VerifiedAuthority
from .procedure_profile import MANIFEST, REVIEW, artifact, profile, publication_projection, render_source, source_projection, stable_iri
from .procedure_sqlite import validate_display_metadata


MAX_FILE_BYTES = 1024 * 1024


def _reject(code, detail):
    raise DomainError(code, detail)


def _snapshot(value, kind, wire_version=1):
    try:
        snapshot = Snapshot.of(value)
        if len(snapshot.text.encode()) > MAX_REQUEST_BYTES:
            _reject("malformed_request", "Procedure request exceeds the transport bound")
        validator = validate_v2_wire if wire_version == 2 else validate_wire
        validator(snapshot.value, kind)
        return snapshot
    except RuntimeClientError as exc:
        raise DomainError("malformed_request", "Procedure request violates the closed wire contract") from exc


def _decode(encoded):
    try:
        raw = base64.b64decode(encoded, validate=True)
    except ValueError as exc:
        raise DomainError("malformed_request", "Procedure file is not valid base64") from exc
    if len(raw) > MAX_FILE_BYTES or base64.b64encode(raw).decode("ascii") != encoded:
        _reject("malformed_request", "Procedure file exceeds bounds or has noncanonical base64")
    return raw


def _validate_semantics(content):
    def check_local_references(value):
        if isinstance(value, dict):
            for key, subvalue in value.items():
                if key in ("$ref", "$dynamicRef") and (not isinstance(subvalue, str) or not subvalue.startswith("#")):
                    _reject("malformed_request", "Procedure semantics cannot depend on external definitions")
                check_local_references(subvalue)
        elif isinstance(value, list):
            for item in value:
                check_local_references(item)

    for field in ("inputSchema", "outcomes"):
        try:
            Draft202012Validator.check_schema(content[field])
        except SchemaError as exc:
            raise DomainError("malformed_request", "Procedure content has an invalid input or outcome schema") from exc
        check_local_references(content[field])


class ProcedureApplication:
    def __init__(self, store, *, verifier, manifest_verifier=None, enable_v2=False, publication_selection=None,
                 audience=DEFAULT_AUDIENCE, clock=None):
        if verifier is None:
            raise ValueError("Procedure requires an explicit owner authority verifier")
        self.store, self.verifier, self.manifest_verifier = store, verifier, manifest_verifier
        self.audience = audience
        self.enable_v2 = enable_v2
        self.publication_selection = None if publication_selection is None else Snapshot.of(publication_selection)
        self.clock = clock or (lambda: time.time_ns() // 1_000_000)
        self._cursor_key = secrets.token_bytes(32)
        _, current_profile, _ = profile()
        self._profile_sha256 = current_profile["sha256"]

    def capabilities(self, wire_version=1):
        with self.store.transaction() as tx:
            repository = tx.procedure_repository()
            if repository is None or not repository.physical:
                _reject("not_ready", "The identified owner has no Procedure physical file storage")
            if wire_version == 2:
                self._require_v2(repository)
            repository.files.directory.check_directory()
        commands, queries = (V2_COMMANDS, V2_QUERIES) if wire_version == 2 else (COMMANDS, QUERIES)
        return {"schema": f"procedure.capabilities.v{wire_version}", "transport": f"procedure.transport.v{wire_version}",
                "profile_sha256": self._profile_sha256, "commands": list(commands), "queries": list(queries)}

    def _require_v2(self, repository):
        if not self.enable_v2 or not repository.discovery:
            _reject("not_ready", "Procedure v2 authority and discovery storage are not admitted")

    def _admit(self, tx, body, snapshot, evidence):
        if type(evidence) is not bytes or not 0 < len(evidence) <= MAX_AUTHORITY_BYTES:
            _reject("unauthenticated", "Current Procedure evidence is required")
        authority = self.verifier.verify(envelope=evidence, command=snapshot, now_ms=self.clock())
        if not isinstance(authority, VerifiedAuthority) or authority.mode != "production_verified":
            _reject("unauthenticated", "Procedure requires verified owner authority")
        self._bind_authority(body, snapshot, authority)
        expected = body["expected_store"]
        info = tx.store_info(body["request_id"], {k: expected[k] for k in ("store_id", "dataset_epoch")})
        if info["activation_id"] != expected["activation_id"]:
            _reject("identity_mismatch", "Requested Procedure activation differs")
        repository = tx.procedure_repository()
        if repository is None:
            _reject("not_ready", "The identified owner has no Procedure storage")
        if body["schema"] in PROCEDURE_V2_SCHEMAS:
            self._require_v2(repository)
        if repository.physical:
            repository.files.directory.check_directory()
        elif body["schema"] == "procedure.command.v1":
            _reject("not_ready", "Procedure writes require immutable physical object storage")
        return authority, repository

    def _bind_authority(self, body, snapshot, authority):
        identifier(authority.subject_id)
        identifier(authority.key_id)
        digest(authority.descriptor_fingerprint)
        opcodes = PROCEDURE_V2_OPCODES if body["schema"] in PROCEDURE_V2_SCHEMAS else PROCEDURE_OPCODES
        if (authority.audience != self.audience or authority.operation != body["operation"]
                or authority.resource != resource_for(body) or authority.request_digest != snapshot.digest
                or type(authority.opcode) is not int or authority.opcode != opcodes[body["operation"]]
                or type(authority.session_id) is not str or not re.fullmatch(r"[a-f0-9]{32}", authority.session_id)
                or type(authority.nonce) is not str or not re.fullmatch(r"[a-f0-9]{24}", authority.nonce)):
            _reject("forbidden", "Authority does not bind the Procedure operation and scoped resource")
        if (type(authority.issued_at_ms) is not int or type(authority.expires_at_ms) is not int
                or not authority.issued_at_ms <= self.clock() < authority.expires_at_ms
                or not 0 < authority.expires_at_ms - authority.issued_at_ms <= MAX_CONTEXT_MS):
            _reject("unauthenticated", "Procedure evidence is expired or outside its supported lifetime")

    @staticmethod
    def _replay(tx, authority):
        tx.admit_replay(subject_id=authority.subject_id, session_id=authority.session_id, opcode=authority.opcode,
                        nonce=authority.nonce, expires_at_ms=authority.expires_at_ms)

    def execute(self, command, evidence, *, wire_version=1):
        snapshot = _snapshot(command, "command", wire_version)
        body = snapshot.value
        with self.store.transaction() as tx:
            authority, repository = self._admit(tx, body, snapshot, evidence)
            prior = tx.request_result(authority.subject_id, body["request_id"])
            if prior:
                if prior.request_digest != snapshot.digest:
                    _reject("idempotency_conflict", "Procedure request identity has different intent")
                result = {**prior.response.value, "duplicate": True}
                self._recheck(body, snapshot, authority, evidence)
                validator = validate_v2_wire if wire_version == 2 else validate_wire
                return validator(result, "command_result")
            self._replay(tx, authority)
            if body["operation"] == "procedure.publish":
                result = self._publish(tx, repository, body, authority)
            else:
                result = self._revise(repository, body, authority)
            self._recheck(body, snapshot, authority, evidence)
            response = self._response(body, result, command=True, wire_version=wire_version)
            tx.record_result(RequestResult(authority.subject_id, body["request_id"], snapshot.digest, Snapshot.of(response)))
            return response

    def query(self, query, evidence, *, wire_version=1):
        snapshot = _snapshot(query, "query", wire_version)
        body = snapshot.value
        with self.store.transaction() as tx:
            authority, repository = self._admit(tx, body, snapshot, evidence)
            self._replay(tx, authority)
            action = self._query_v2 if wire_version == 2 else self._query
            result = action(tx, repository, body, authority)
            self._recheck(body, snapshot, authority, evidence)
            return self._response(body, result, command=False, wire_version=wire_version)

    def _recheck(self, body, snapshot, original, evidence):
        current = self.verifier.verify(envelope=evidence, command=snapshot, now_ms=self.clock())
        if current != original:
            _reject("forbidden", "Procedure authority changed during the transaction")
        self._bind_authority(body, snapshot, current)

    @staticmethod
    def _response(request, value, *, command, wire_version):
        common = {"request_id": request["request_id"], "operation": request["operation"],
                  "store": request["expected_store"], "namespace": request["namespace"]}
        validator = validate_v2_wire if wire_version == 2 else validate_wire
        if command:
            return validator({"schema": f"procedure.result.v{wire_version}", **common, "duplicate": False, "result": value},
                             "command_result")
        return validator({"schema": f"procedure.query-result.v{wire_version}", **common, "data": value}, "query_result")

    @staticmethod
    def _file(repository, store, namespace, raw, media_type):
        if len(raw) > MAX_FILE_BYTES:
            _reject("malformed_request", "Generated Procedure file exceeds the supported limit")
        file_hash = repository.files.put(raw)
        identity = f"urn:zenith:runtime:procedure-file:{store['store_id']}:{namespace}:{file_hash}"
        return artifact(raw, identity=identity, revision=identity + ":bytes", media_type=media_type)

    def _originals(self, repository, store, namespace, entries):
        if len({entry["name"] for entry in entries}) != len(entries):
            _reject("malformed_request", "Imported original names are ambiguous")
        originals = []
        for entry in entries:
            origin = entry.get("origin")
            if origin is not None:
                path = origin["path"]
                if not path.isprintable() or "\\" in path or any(part in ("", ".", "..") for part in path.split("/")):
                    _reject("malformed_request", "Asserted original provenance requires a relative source path")
            reference = self._file(repository, store, namespace, _decode(entry["content_base64"]), entry["media_type"])
            originals.append({"name": entry["name"], "artifact": reference, "origin": origin})
        return originals

    def _instruction_refs(self, repository, store, namespace, entries):
        if len({entry["name"] for entry in entries}) != len(entries):
            _reject("malformed_request", "Procedure instruction names are ambiguous")
        bindings = []
        for entry in entries:
            if len(set(entry["step_ids"])) != len(entry["step_ids"]):
                _reject("malformed_request", "Procedure instruction step bindings are ambiguous")
            fields = {key: entry[key] for key in ("name", "role", "step_ids", "resource_requirements")}
            bindings.append({**fields, "artifact": self._file(repository, store, namespace,
                             _decode(entry["content_base64"]), entry["media_type"])})
        return bindings

    def _replacement_originals(self, repository, store, namespace, source, replacement):
        if source["source_mode"] != "imported":
            _reject("not_ready", "Only an imported Procedure can replace its original documents")
        selected = replacement["entries"]
        if len({item["name"] for item in selected}) != len(selected):
            _reject("malformed_request", "Replacement original names are ambiguous")
        previous = {entry["name"]: entry for entry in source["imported_document_refs"]}
        originals = []
        for item in selected:
            if item["action"] == "retain":
                retained = previous.get(item["name"])
                if retained is None or retained["artifact"] != item["artifact"]:
                    _reject("not_found", "Original is absent from the exact reviewed Procedure source")
                self._read_file(repository, retained["artifact"])
                originals.append(retained)
            else:
                originals.extend(self._originals(repository, store, namespace, [item]))
        return originals

    def _revise(self, repository, body, authority):
        p, operation, store, namespace = body["payload"], body["operation"], body["expected_store"], body["namespace"]
        procedure_id = p["procedure_id"]
        display = p.get("display_metadata")
        if display is not None:
            validate_display_metadata(display)
        prior = repository.source(namespace, procedure_id)
        if operation in ("procedure.source.create", "procedure.source.import"):
            if prior is not None:
                _reject("version_conflict", "Procedure source already exists in this namespace")
            previous, revision = None, 1
            mode = "imported" if operation == "procedure.source.import" else "native"
            originals = self._originals(repository, store, namespace, p.get("originals", []))
            original_author = p.get("asserted_original_author")
        else:
            source, previous, _ = self._get_source(repository, store, namespace, procedure_id, p["source_ref"])
            if source["source_version"] != prior[0]["source_version"]:
                _reject("version_conflict", "Procedure source head changed")
            mode, revision = source["source_mode"], source["source_version"] + 1
            originals, original_author = source["imported_document_refs"], source["provenance"]["asserted_original_author"]
            replacement = p.get("originals")
            if replacement is not None and replacement["choice"] == "replace":
                originals = self._replacement_originals(repository, store, namespace, source, replacement)
                original_author = replacement["asserted_original_author"]
        evidence = None
        state = "native" if mode == "native" else "unreconciled"
        if operation == "procedure.source.reconcile":
            if source["provenance"]["reconciliation"]["state"] != "unreconciled" or not p["coverage"].strip():
                _reject("not_ready", "Reconciliation needs an exact unreconciled import and coverage evidence")
            content = source["semantic_content"]
            instructions = source["instruction_refs"]
            evidence = self._file(repository, store, namespace, p["coverage"].encode(), REVIEW)
            state = "reconciled"
        else:
            content = p["semantic_content"]
            _validate_semantics(content)
            if prior is not None and content["id"] != prior[0]["semantic_content"]["id"]:
                _reject("version_conflict", "A revision must keep the stable normative identity")
            instructions = self._instruction_refs(repository, store, namespace, p["instructions"])
        schema_ref, definitions, _ = profile()
        record = {"schema": "procedure.source.v1", "namespace": namespace, "procedure_id": procedure_id,
                  "source_version": revision, "previous_source_ref": previous, "semantic_content": content,
                  "source_mode": mode, "imported_document_refs": originals, "instruction_refs": instructions,
                  "rendered_document_ref": self._file(repository, store, namespace, render_source(content), "application/json"),
                  "content_schema_ref": schema_ref, "definition_set_ref": definitions,
                  "provenance": {"authenticated_submitter": authority.subject_id, "asserted_original_author": original_author,
                                 "recorded_at_ms": self.clock(), "reconciliation": {"state": state, "evidence_ref": evidence}}}
        source_ref, raw = source_projection(store, record)
        if len(raw) > MAX_FILE_BYTES:
            _reject("malformed_request", "Procedure JSON-LD exceeds the retained document bound")
        repository.append_source(record, repository.files.put(raw), display)
        return self._summary(record, source_ref, repository=repository if body["schema"] in PROCEDURE_V2_SCHEMAS else None)

    @staticmethod
    def _summary(source, ref, *, repository=None):
        output = {**{key: source[key] for key in ("procedure_id", "source_version", "source_mode")},
                  "source_ref": ref, "reconciliation": source["provenance"]["reconciliation"]["state"]}
        if repository is not None:
            output["display_metadata"] = repository.display_metadata(
                source["namespace"], source["procedure_id"], source["source_version"])
            output["recorded_at_ms"] = source["provenance"]["recorded_at_ms"]
        return output

    @staticmethod
    def _projected_source(repository, store, row):
        source, stored_hash = row
        reference, raw = source_projection(store, source)
        if reference["sha256"] != stored_hash or repository.files.get(stored_hash) != raw:
            _reject("storage_unavailable", "Retained Procedure projection differs from the exact source")
        return source, reference, raw

    @classmethod
    def _get_source(cls, repository, store, namespace, procedure_id, expected):
        stable = stable_iri(store, namespace, procedure_id)
        match = re.fullmatch(re.escape(stable) + r":v([1-9][0-9]{0,15})", expected["revisionId"])
        if expected["id"] != stable or match is None or int(match[1]) > 2**53 - 1:
            _reject("not_found", "Procedure source is absent in this scope")
        row = repository.source_revision(namespace, procedure_id, int(match[1]))
        if row is None:
            _reject("not_found", "Procedure source is absent in this scope")
        source, reference, raw = cls._projected_source(repository, store, row)
        if reference != expected:
            _reject("not_found", "Procedure source does not match the complete retained reference")
        return source, reference, raw

    def _publish(self, tx, repository, body, authority):
        p, store, namespace = body["payload"], body["expected_store"], body["namespace"]
        source, source_ref, _ = self._get_source(repository, store, namespace, p["procedure_id"], p["source_ref"])
        current = repository.source(namespace, p["procedure_id"])
        if source["source_version"] != current[0]["source_version"]:
            _reject("version_conflict", "Reviewed Procedure source is no longer current")
        if source["provenance"]["reconciliation"]["state"] == "unreconciled":
            _reject("not_ready", "Imported Procedure source requires explicit reconciliation")
        if self.manifest_verifier is None:
            _reject("not_ready", "No qualified Frank manifest verifier is configured")
        for reference in self._source_file_refs(source):
            self._read_file(repository, reference)
        now = self.clock()
        pin = p["pin"]
        active, prepared = prepare_publication(tx, process_id=pin["process_id"], expected_version=p["expected_process_version"],
                                               draft_revision=p["draft_revision"], version_id=pin["process_version"], now=now)
        if prepared["pin"] != pin or Snapshot.of(prepared["source_draft"]).digest != p["draft_sha256"]:
            _reject("incompatible_version", "Compilation pin or exact source draft differs from the reviewed publication")
        input_key = p["manifest_input"]
        if prepared["compiled"]["inputs"].get(input_key, {}).get("kind") != "artifact":
            _reject("incompatible_version", "The compiled process has no declared manifest artifact input")
        raw = self._manifest_bytes(tx, p["manifest"])
        binding_input = Snapshot.of({"source": source, "source_ref": source_ref,
                                     "compiled": prepared["compiled"], "pin": pin}).value
        verified = self.manifest_verifier(raw=raw, **binding_input)
        if not isinstance(verified, dict) or set(verified) not in (
                {"schema_ref", "step_ids"}, {"schema_ref", "step_ids", "manifest_input"}):
            _reject("not_ready", "Frank manifest verification did not establish an exact compiled scope")
        steps = {step["step_id"]: step for step in prepared["compiled"]["steps"]}
        covered = verified["step_ids"]
        declared = {step_id for instruction in source["instruction_refs"] for step_id in instruction["step_ids"]}
        if (type(covered) is not tuple or not covered or any(type(step) is not str for step in covered)
                or len(set(covered)) != len(covered) or not declared <= set(covered) <= steps.keys()):
            _reject("incompatible_version", "Frank manifest lacks the exact executable step coverage")
        shared = {key for key, spec in prepared["compiled"]["inputs"].items() if spec["kind"] == "artifact"}
        for step in covered:
            shared.intersection_update(value["name"] for value in steps[step]["bindings"].values() if value["source"] == "run_input")
        if (input_key not in shared or verified.get("manifest_input", input_key) != input_key
                or "manifest_input" not in verified and shared != {input_key}):
            _reject("incompatible_version", "The exact manifest input does not bind all approved executable steps")
        for instruction in source["instruction_refs"]:
            required = set(instruction["resource_requirements"])
            if any(not required <= set(steps[step]["resources"]) for step in instruction["step_ids"]):
                _reject("incompatible_version", "Executable step lacks the retained instruction resource requirements")
        binding = {"schema": "procedure.publication.v1", "namespace": namespace, "procedure_id": p["procedure_id"],
                   "source_ref": source_ref, "pin": pin, "draft_revision": p["draft_revision"], "draft_sha256": p["draft_sha256"],
                   "manifest": p["manifest"], "manifest_input": input_key, "manifest_schema_ref": verified["schema_ref"],
                   "published_by": authority.subject_id, "published_at_ms": now}
        binding_ref, projection = publication_projection(store, binding)
        version = commit_publication(tx, active, prepared)
        repository.bind_publication(binding, repository.files.put(projection), raw)
        Runtime._event(tx, "process.published", {**body, "resource": "processes/" + pin["process_id"]},
                       version, now, prepared, authority.mode)
        return {"binding": binding, "binding_ref": binding_ref, "jsonld": json.loads(projection)}

    @staticmethod
    def _manifest_bytes(tx, manifest):
        ref = ArtifactRef(**manifest)
        if ref.media_type != MANIFEST:
            _reject("incompatible_version", "Procedure publication requires the exact Frank manifest media type")
        retained = load(tx, RecordKind.ARTIFACT, ref.content_hash).value.value
        if retained["artifact"] != manifest:
            _reject("incompatible_version", "Manifest reference differs from the retained artifact")
        raw = _decode(retained["content_base64"])
        ref.verify(raw)
        return raw

    def _query(self, tx, repository, body, authority):
        operation, p, store, namespace = body["operation"], body["payload"], body["expected_store"], body["namespace"]
        if operation in ("procedure.source.catalog", "procedure.source.history"):
            return self._page(repository, body, authority)
        source, reference, raw = self._get_source(repository, store, namespace, p["procedure_id"], p["source_ref"])
        if operation == "procedure.source.get":
            return {"source": source, "source_ref": reference, "jsonld": json.loads(raw)}
        if operation == "procedure.file.get":
            requested = p["artifact"]
            if requested != reference and requested not in self._source_file_refs(source):
                _reject("not_found", "Procedure file is absent in this source revision")
            value = self._read_file(repository, requested)
            return {"artifact": requested, "content_base64": base64.b64encode(value).decode("ascii")}
        return self._publication_data(tx, repository, store, namespace, p["procedure_id"], reference, p["pin"])

    @classmethod
    def _publication_data(cls, tx, repository, store, namespace, procedure_id, reference, pin):
        retained = repository.publication(pin["process_version"])
        if retained is None:
            _reject("not_found", "No publication exists for this exact source and executable pin")
        binding, file_hash = retained
        if (binding["namespace"], binding["procedure_id"], binding["source_ref"], binding["pin"]) != (
                namespace, procedure_id, reference, pin):
            _reject("not_found", "No publication exists for this exact source and executable pin")
        version = load(tx, RecordKind.PROCESS_VERSION, pin["process_version"]).value.value
        if (version["pin"] != binding["pin"] or Snapshot.of(version["compiled"]).digest != binding["pin"]["compilation_hash"]
                or version["source_revision"] != binding["draft_revision"]
                or Snapshot.of(version["source_draft"]).digest != binding["draft_sha256"]):
            _reject("storage_unavailable", "Stored publication lost its executable or draft binding")
        raw = cls._manifest_bytes(tx, binding["manifest"])
        if repository.physical and repository.read_manifest(binding) != raw:
            _reject("storage_unavailable", "Physical Procedure manifest differs from its retained Runtime artifact")
        binding_ref, projection = publication_projection(store, binding)
        if binding_ref["sha256"] != file_hash or repository.files.get(file_hash) != projection:
            _reject("storage_unavailable", "Stored publication differs from its exact owner binding")
        return {"binding": binding, "binding_ref": binding_ref, "jsonld": json.loads(projection)}

    def _query_v2(self, tx, repository, body, authority):
        operation = body["operation"]
        if operation == "procedure.source.catalog":
            return self._page(repository, body, authority, wire_version=2)
        if operation == "procedure.command.result.get":
            return self._original_result(tx, body, authority)
        p, store, namespace = body["payload"], body["expected_store"], body["namespace"]
        procedure_id = p["procedure_id"]
        source, reference, _ = self._get_source(repository, store, namespace, procedure_id, p["source_ref"])
        if operation == "procedure.publication.list":
            return self._publication_page(tx, repository, body, authority, reference)
        return self._publication_eligibility(tx, repository, body, source, reference)

    def _publication_page(self, tx, repository, body, authority, reference):
        p, store, namespace = body["payload"], body["expected_store"], body["namespace"]
        procedure_id, limit = p["procedure_id"], p["limit"]
        key = namespace, procedure_id, reference["sha256"]
        scope = {"store": store, "namespace": namespace, "procedure_id": procedure_id, "source_ref": reference,
                 "operation": body["operation"], "viewer": authority.subject_id, "key": authority.key_id,
                 "descriptor": authority.descriptor_fingerprint, "watermark": repository.publication_count(*key)}
        after = self._cursor(p["cursor"], scope)
        versions = repository.publication_versions(*key, after=after, limit=limit + 1)
        rows = []
        for version in versions[:limit]:
            retained = repository.publication(version)
            if retained is None:
                _reject("storage_unavailable", "Procedure publication discovery lost its retained binding")
            verified = self._publication_data(tx, repository, store, namespace, procedure_id, reference, retained[0]["pin"])
            rows.append({"binding_ref": verified["binding_ref"], **{
                name: verified["binding"][name] for name in ("pin", "manifest", "published_at_ms")}})
        cursor = self._encode_cursor(scope, versions[limit - 1]) if len(versions) > limit else None
        return {"procedure_id": procedure_id, "source_ref": reference, "rows": rows, "next_cursor": cursor}

    def _publication_eligibility(self, tx, repository, body, source, reference):
        p, store, namespace = body["payload"], body["expected_store"], body["namespace"]
        procedure_id, pin = p["procedure_id"], p["pin"]
        verified = self._publication_data(tx, repository, store, namespace, procedure_id, reference, pin)
        if verified["binding_ref"] != p["binding_ref"]:
            _reject("not_found", "The selected Procedure publication does not match its exact retained reference")
        selection = self.publication_selection
        selected = None if selection is None else selection.value
        current, _ = repository.source(namespace, procedure_id)
        selection_digest = None
        if current["source_version"] != source["source_version"]:
            eligibility = "source_superseded"
        elif (selected is None or self.manifest_verifier is None or
              selected["store"] != store or selected["source"]["namespace"] != namespace or
              selected["source"]["procedure_id"] != procedure_id):
            eligibility = "selection_unavailable"
        else:
            selection_digest = selection.digest
            eligible = (selected["source"]["source_ref"] == reference
                        and selected["manifest_sha256"] == verified["binding"]["manifest"]["content_hash"])
            if eligible:
                for attachment in self._source_file_refs(source):
                    self._read_file(repository, attachment)
            eligibility = "eligible" if eligible else "selection_mismatch"
        return {"procedure_id": procedure_id, "source_ref": reference, "binding_ref": verified["binding_ref"],
                "pin": pin, "eligibility": eligibility, "selection_digest": selection_digest, "observed_at_ms": self.clock()}

    @staticmethod
    def _original_result(tx, body, authority):
        p, store, namespace = body["payload"], body["expected_store"], body["namespace"]
        prior = tx.request_result(authority.subject_id, p["original_request_id"])
        absent = {"status": "absent"}
        if prior is None or prior.request_digest != p["original_request_digest"]:
            return absent
        committed = prior.response.value
        validator = validate_wire if p["original_wire_version"] == 1 else validate_v2_wire
        try:
            validator(committed, "command_result")
        except RuntimeClientError:
            return absent
        if (committed["operation"], committed["request_id"], committed["store"], committed["namespace"], committed["duplicate"]) != (
                p["original_operation"], p["original_request_id"], store, namespace, False):
            return absent
        result = committed["result"]
        source = result["binding"] if p["original_operation"] == "procedure.publish" else result
        procedure_id = p["procedure_id"]
        if (source["procedure_id"] != procedure_id
                or source["source_ref"]["id"] != stable_iri(store, namespace, procedure_id)):
            return absent
        return {"status": "committed", "original_request_digest": prior.request_digest, "original_result": committed}

    @staticmethod
    def _source_file_refs(source):
        refs = [source["rendered_document_ref"]]
        refs.extend(entry["artifact"] for entry in source["imported_document_refs"] + source["instruction_refs"])
        evidence = source["provenance"]["reconciliation"]["evidence_ref"]
        if evidence is not None:
            refs.append(evidence)
        return refs

    @staticmethod
    def _read_file(repository, reference):
        value = repository.files.get(reference["sha256"])
        if len(value) != reference["byteLength"]:
            _reject("storage_unavailable", "Retained Procedure file length does not match its reference")
        return value

    def _page(self, repository, body, authority, *, wire_version=1):
        p, store, namespace = body["payload"], body["expected_store"], body["namespace"]
        procedure_id = p.get("procedure_id")
        if procedure_id is None:
            watermark = repository.visible_revision(namespace=namespace)
        else:
            current = repository.source(namespace, procedure_id)
            if current is None:
                _reject("not_found", "Procedure source is absent in this scope")
            watermark = current[0]["source_version"]
        scope = {"store": store, "namespace": namespace, "procedure_id": procedure_id, "operation": body["operation"],
                 "viewer": authority.subject_id, "key": authority.key_id, "descriptor": authority.descriptor_fingerprint,
                 "watermark": watermark}
        if wire_version == 2:
            scope["wire_version"] = 2
        after = self._cursor(p["cursor"], scope)
        arguments = {"namespace": namespace, "after": after, "limit": p["limit"] + 1}
        entries = repository.catalog(**arguments) if procedure_id is None else repository.history(procedure_id=procedure_id, **arguments)
        rows = []
        for entry in entries[:p["limit"]]:
            source, ref, _ = self._projected_source(repository, store, entry)
            rows.append(self._summary(source, ref, repository=repository if wire_version == 2 else None))
        cursor = None
        if len(entries) > p["limit"]:
            cursor = self._encode_cursor(scope, rows[-1]["procedure_id" if procedure_id is None else "source_version"])
        return {"rows": rows, "next_cursor": cursor}

    def _encode_cursor(self, scope, position):
        # Sign only the opaque position and a scope digest; no session, viewer,
        # key or hidden-namespace identifiers are returned in the cursor.
        raw = Snapshot.of({"scope": Snapshot.of(scope).digest, "position": position}).text.encode()
        signed = hmac.digest(self._cursor_key, raw, "sha256") + raw
        return base64.urlsafe_b64encode(signed).decode().rstrip("=")

    def _cursor(self, cursor, scope):
        if cursor is None:
            return None
        try:
            signed = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
            signature, raw = signed[:32], signed[32:]
            if not hmac.compare_digest(signature, hmac.digest(self._cursor_key, raw, "sha256")):
                raise ValueError("cursor signature")
            value = json.loads(raw)
            if set(value) != {"scope", "position"} or value["scope"] != Snapshot.of(scope).digest:
                raise ValueError("cursor scope")
            return value["position"]
        except (ValueError, UnicodeError) as exc:
            raise DomainError("cursor_stale", "Start a new Procedure page in the current authorized scope") from exc
