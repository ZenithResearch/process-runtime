"""Transactional immutable file and revision storage for the Procedure owner."""
import base64
import sqlite3

from .domain import DomainError, Snapshot, sha256
from .procedure_files import ProcedureObjectDirectory


PROCEDURE_VERSION = 3
PHYSICAL_VERSION = 4
DISCOVERY_VERSION = 5
TABLES = ("procedure_file", "procedure_revision", "procedure_publication")
STATEMENTS = [
    "CREATE TABLE procedure_file (sha256 TEXT PRIMARY KEY, body_base64 TEXT NOT NULL)",
    "CREATE TABLE procedure_revision (namespace TEXT NOT NULL, procedure_id TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision>0), "
    "body TEXT NOT NULL, body_hash TEXT NOT NULL, file_hash TEXT NOT NULL REFERENCES procedure_file(sha256), PRIMARY KEY(namespace,procedure_id,revision))",
    "CREATE TABLE procedure_publication (version_id TEXT PRIMARY KEY REFERENCES process_version(id), "
    "body TEXT NOT NULL, body_hash TEXT NOT NULL, file_hash TEXT NOT NULL REFERENCES procedure_file(sha256))",
]
for table in TABLES:
    for action in ("UPDATE", "DELETE"):
        STATEMENTS.append(f"CREATE TRIGGER immutable_{table}_{action.lower()} BEFORE {action} ON {table} "
                          "BEGIN SELECT RAISE(ABORT,'immutable_record'); END")
CHECKSUM = sha256("\n".join(STATEMENTS).encode())
PHYSICAL_TABLES = ("procedure_object_file", "procedure_manifest_file")
PHYSICAL_STATEMENTS = [
    "CREATE TABLE procedure_object_file (sha256 TEXT PRIMARY KEY REFERENCES procedure_file(sha256), "
    "file_name TEXT NOT NULL UNIQUE CHECK(file_name=sha256||'.blob'), byte_length INTEGER NOT NULL CHECK(byte_length>=0))",
    "CREATE TABLE procedure_manifest_file (version_id TEXT PRIMARY KEY REFERENCES procedure_publication(version_id), "
    "sha256 TEXT NOT NULL REFERENCES procedure_object_file(sha256))",
]
for table in PHYSICAL_TABLES:
    for action in ("UPDATE", "DELETE"):
        PHYSICAL_STATEMENTS.append(f"CREATE TRIGGER immutable_{table}_{action.lower()} BEFORE {action} ON {table} "
                                   "BEGIN SELECT RAISE(ABORT,'immutable_record'); END")
PHYSICAL_CHECKSUM = sha256("\n".join(PHYSICAL_STATEMENTS).encode())
DISCOVERY_TABLES = ("procedure_display_metadata", "procedure_publication_index")
DISCOVERY_STATEMENTS = [
    "CREATE TABLE procedure_display_metadata (namespace TEXT NOT NULL, procedure_id TEXT NOT NULL, revision INTEGER NOT NULL, "
    "body TEXT NOT NULL, body_hash TEXT NOT NULL, PRIMARY KEY(namespace,procedure_id,revision), "
    "FOREIGN KEY(namespace,procedure_id,revision) REFERENCES procedure_revision(namespace,procedure_id,revision))",
    "CREATE TABLE procedure_publication_index (namespace TEXT NOT NULL, procedure_id TEXT NOT NULL, "
    "source_file_hash TEXT NOT NULL REFERENCES procedure_object_file(sha256), "
    "version_id TEXT NOT NULL UNIQUE REFERENCES procedure_publication(version_id), "
    "PRIMARY KEY(namespace,procedure_id,source_file_hash,version_id))",
    "CREATE INDEX procedure_revision_exact_source ON procedure_revision(namespace,procedure_id,file_hash)",
]
for table in DISCOVERY_TABLES:
    for action in ("UPDATE", "DELETE"):
        DISCOVERY_STATEMENTS.append(f"CREATE TRIGGER immutable_{table}_{action.lower()} BEFORE {action} ON {table} "
                                    "BEGIN SELECT RAISE(ABORT,'immutable_record'); END")
DISCOVERY_CHECKSUM = sha256("\n".join(DISCOVERY_STATEMENTS).encode())


def validate_display_metadata(value, *, code="malformed_request"):
    if (type(value) is not dict or set(value) not in ({"title"}, {"title", "summary"})
            or type(value["title"]) is not str or not 1 <= len(value["title"]) <= 120
            or not value["title"].isprintable() or value["title"].strip() != value["title"]
            or ("summary" in value and (type(value["summary"]) is not str or len(value["summary"]) > 1000))):
        raise DomainError(code, "Procedure display metadata has an unsupported shape")
    return value


def _checked(body, expected_hash):
    value = Snapshot(body)
    if value.digest != expected_hash:
        raise DomainError("storage_unavailable", "Procedure storage failed its integrity check")
    return value.value


def verify_extension(db):
    """Reject torn installations, missing triggers or unsupported storage layouts."""
    version = db.execute("PRAGMA user_version").fetchone()[0]
    statements = STATEMENTS if version >= PROCEDURE_VERSION else []
    if version >= PHYSICAL_VERSION:
        statements = [*statements, *PHYSICAL_STATEMENTS]
    if version >= DISCOVERY_VERSION:
        statements = [*statements, *DISCOVERY_STATEMENTS]
    expected = {sql.split(" ")[2]: sql for sql in statements}
    selected = db.execute(
        "SELECT name,sql FROM sqlite_schema WHERE name LIKE 'procedure_%' OR name LIKE 'immutable_procedure_%'"
    ).fetchall()
    if dict(selected) != expected:
        raise DomainError("storage_unavailable", "Procedure storage does not match its migration")


def verify_index(db):
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if version < PHYSICAL_VERSION:
        return
    missing_object = db.execute(
        "SELECT 1 FROM procedure_file f LEFT JOIN procedure_object_file p ON p.sha256=f.sha256 "
        "WHERE p.sha256 IS NULL LIMIT 1"
    ).fetchone()
    missing_manifest = db.execute(
        "SELECT 1 FROM procedure_publication b LEFT JOIN procedure_manifest_file p ON p.version_id=b.version_id "
        "WHERE p.sha256 IS NULL LIMIT 1"
    ).fetchone()
    if missing_object or missing_manifest:
        raise DomainError("storage_unavailable", "Procedure backup inventory lacks its exact physical file pointers")
    if version < DISCOVERY_VERSION:
        return
    for table in DISCOVERY_TABLES:
        if db.execute(f"PRAGMA foreign_key_check({table})").fetchone() is not None:
            raise DomainError("storage_unavailable", "Procedure discovery points outside retained owner records")
    for body, checksum in db.execute("SELECT body,body_hash FROM procedure_display_metadata"):
        validate_display_metadata(_checked(body, checksum), code="storage_unavailable")
    for row in db.execute(
            "SELECT b.body,b.body_hash,b.version_id,i.namespace,i.procedure_id,i.source_file_hash FROM procedure_publication b "
            "LEFT JOIN procedure_publication_index i ON i.version_id=b.version_id"):
        body, checksum, version_id, *target = row
        binding = _checked(body, checksum)
        try:
            expected = [binding["namespace"], binding["procedure_id"], binding["source_ref"]["sha256"]]
            expected_version = binding["pin"]["process_version"]
        except (KeyError, TypeError) as exc:
            raise DomainError("storage_unavailable", "Stored Procedure publication is malformed") from exc
        if (target != expected or expected_version != version_id
                or db.execute("SELECT 1 FROM procedure_revision WHERE namespace=? AND procedure_id=? AND file_hash=?",
                              target).fetchone() is None):
            raise DomainError("storage_unavailable", "Procedure publication index differs from its exact source binding")


def committed_file(db, content_hash):
    if db.execute("PRAGMA user_version").fetchone()[0] < PHYSICAL_VERSION:
        return False
    return db.execute("SELECT 1 FROM procedure_object_file WHERE sha256=?", (content_hash,)).fetchone() is not None


class ProcedureFiles:
    def __init__(self, connection, directory=None):
        self._db = connection
        self.directory = directory

    def _metadata(self, content_hash):
        if self.directory is None:
            return None
        return self._db().execute("SELECT file_name,byte_length FROM procedure_object_file WHERE sha256=?", (content_hash,)).fetchone()

    def put(self, value):
        if not self._db().in_transaction:
            raise DomainError("storage_unavailable", "Procedure file pointers require the owner transaction")
        content_hash = sha256(value)
        if self.directory is not None and self._metadata(content_hash) is not None:
            if self.get(content_hash) != value:
                raise DomainError("storage_unavailable", "Conflicting physical Procedure file identity")
            return content_hash
        self._db().execute("INSERT OR IGNORE INTO procedure_file VALUES (?,?)",
                           (content_hash, base64.b64encode(value).decode("ascii")))
        if self.recovery_copy(content_hash) != value:
            raise DomainError("storage_unavailable", "Conflicting procedure file identity")
        if self.directory is not None:
            self._index(content_hash, value)
        return content_hash

    def _index(self, content_hash, value):
        if self.directory.publish(value) != content_hash:
            raise DomainError("storage_unavailable", "Published file identity disagrees with retained content")
        self._db().execute("INSERT INTO procedure_object_file VALUES (?,?,?)",
                           (content_hash, ProcedureObjectDirectory.filename(content_hash), len(value)))

    def get(self, content_hash):
        if self.directory is None:
            return self.recovery_copy(content_hash)
        pointer = self._metadata(content_hash)
        if pointer is None or pointer[0] != ProcedureObjectDirectory.filename(content_hash):
            raise DomainError("storage_unavailable", "Procedure object is missing its exact file pointer")
        raw = self.directory.read(content_hash)
        if raw is None or len(raw) != pointer[1]:
            raise DomainError("storage_unavailable", "Procedure object file is unavailable or incomplete")
        return raw

    def recovery_copy(self, content_hash):
        row = self._db().execute("SELECT body_base64 FROM procedure_file WHERE sha256=?", (content_hash,)).fetchone()
        if row is None:
            raise DomainError("storage_unavailable", "Referenced procedure file is absent")
        try:
            value = base64.b64decode(row[0], validate=True)
        except ValueError as exc:
            raise DomainError("storage_unavailable", "Retained procedure file is malformed") from exc
        if sha256(value) != content_hash:
            raise DomainError("storage_unavailable", "Retained procedure file failed byte verification")
        return value

    def index_legacy(self):
        for (content_hash,) in self._db().execute("SELECT sha256 FROM procedure_file ORDER BY sha256"):
            self._index(content_hash, self.recovery_copy(content_hash))

    def restore(self):
        for content_hash, file_name, length in self._db().execute(
                "SELECT sha256,file_name,byte_length FROM procedure_object_file ORDER BY sha256"):
            raw = self.recovery_copy(content_hash)
            if file_name != ProcedureObjectDirectory.filename(content_hash) or len(raw) != length:
                raise DomainError("storage_unavailable", "Procedure recovery payload does not match the exact file pointer")
            self.directory.publish(raw)


class ProcedureRepository:
    """Only the active SQLite owner transaction supplies this adapter's connection."""
    def __init__(self, connection, directory=None, *, discovery=False):
        self._db = connection
        self.files = ProcedureFiles(connection, directory)
        self.discovery = discovery

    @property
    def physical(self):
        return self.files.directory is not None

    def _source_row(self, row, namespace, procedure_id):
        if row is None:
            return None
        revision, body, checksum, file_hash = row
        source = _checked(body, checksum)
        if (source["namespace"], source["procedure_id"], source["source_version"]) != (namespace, procedure_id, revision):
            raise DomainError("storage_unavailable", "Retained source does not match its index")
        return source, file_hash

    def source(self, namespace, procedure_id):
        row = self._db().execute(
            "SELECT revision,body,body_hash,file_hash FROM procedure_revision WHERE namespace=? AND procedure_id=? "
            "ORDER BY revision DESC LIMIT 1", (namespace, procedure_id),
        ).fetchone()
        return self._source_row(row, namespace, procedure_id)

    def source_revision(self, namespace, procedure_id, revision):
        row = self._db().execute(
            "SELECT revision,body,body_hash,file_hash FROM procedure_revision WHERE namespace=? AND procedure_id=? AND revision=?",
            (namespace, procedure_id, revision),
        ).fetchone()
        return self._source_row(row, namespace, procedure_id)

    def display_metadata(self, namespace, procedure_id, revision):
        if not self.discovery:
            return None
        row = self._db().execute(
            "SELECT body,body_hash FROM procedure_display_metadata WHERE namespace=? AND procedure_id=? AND revision=?",
            (namespace, procedure_id, revision)).fetchone()
        return validate_display_metadata(_checked(*row), code="storage_unavailable") if row else None

    def append_source(self, body, projection_hash, display_metadata=None):
        snapshot = Snapshot.of(body)
        key = (body["namespace"], body["procedure_id"], body["source_version"])
        if display_metadata is not None:
            if not self.discovery:
                raise DomainError("not_ready", "Procedure display metadata requires the reviewed discovery migration")
            validate_display_metadata(display_metadata)
        elif self.discovery and key[2] > 1:
            display_metadata = self.display_metadata(key[0], key[1], key[2] - 1)
        try:
            self._db().execute("INSERT INTO procedure_revision VALUES (?,?,?,?,?,?)",
                               (*key, snapshot.text, snapshot.digest, projection_hash))
            if display_metadata is not None:
                display = Snapshot.of(display_metadata)
                self._db().execute("INSERT INTO procedure_display_metadata VALUES (?,?,?,?,?)",
                                   (*key, display.text, display.digest))
        except sqlite3.IntegrityError as exc:
            raise DomainError("version_conflict", "Procedure source revision already exists") from exc

    def visible_revision(self, *, namespace):
        return self._db().execute("SELECT COUNT(*) FROM procedure_revision WHERE namespace=?", (namespace,)).fetchone()[0]

    def catalog(self, *, namespace, after, limit):
        rows = self._db().execute(
            "SELECT r.procedure_id,r.revision,r.body,r.body_hash,r.file_hash FROM procedure_revision r "
            "WHERE r.namespace=? AND r.procedure_id>? AND r.revision=(SELECT MAX(h.revision) FROM procedure_revision h "
            "WHERE h.namespace=r.namespace AND h.procedure_id=r.procedure_id) ORDER BY r.procedure_id LIMIT ?",
            (namespace, after or "", limit),
        )
        return [self._source_row(row[1:], namespace, row[0]) for row in rows]

    def history(self, *, namespace, procedure_id, after, limit):
        rows = self._db().execute(
            "SELECT revision,body,body_hash,file_hash FROM procedure_revision WHERE namespace=? AND procedure_id=? "
            "AND revision>? ORDER BY revision LIMIT ?", (namespace, procedure_id, after or 0, limit),
        )
        return [self._source_row(row, namespace, procedure_id) for row in rows]

    def bind_publication(self, body, projection_hash, manifest):
        snapshot = Snapshot.of(body)
        try:
            self._db().execute("INSERT INTO procedure_publication VALUES (?,?,?,?)",
                               (body["pin"]["process_version"], snapshot.text, snapshot.digest, projection_hash))
            if self.physical:
                self.bind_manifest(body, manifest)
            if self.discovery:
                self.index_publication(body)
        except sqlite3.IntegrityError as exc:
            raise DomainError("version_conflict", "Procedure publication version already exists") from exc

    def bind_manifest(self, binding, raw):
        reference = binding["manifest"]
        if sha256(raw) != reference["content_hash"] or len(raw) != reference["byte_length"]:
            raise DomainError("storage_unavailable", "Procedure manifest bytes do not match their exact publication reference")
        self._db().execute("INSERT INTO procedure_manifest_file VALUES (?,?)",
                           (binding["pin"]["process_version"], self.files.put(raw)))

    def read_manifest(self, binding):
        if not self.physical:
            return None
        reference = binding["manifest"]
        row = self._db().execute("SELECT sha256 FROM procedure_manifest_file WHERE version_id=?",
                                 (binding["pin"]["process_version"],)).fetchone()
        if row != (reference["content_hash"],):
            raise DomainError("storage_unavailable", "Procedure publication lacks the exact physical manifest reference")
        raw = self.files.get(row[0])
        if len(raw) != reference["byte_length"]:
            raise DomainError("storage_unavailable", "Retained manifest length does not match its publication reference")
        return raw

    def legacy_publications(self):
        for version_id, in self._db().execute("SELECT version_id FROM procedure_publication ORDER BY version_id"):
            yield self.publication(version_id)[0]

    def index_publication(self, binding):
        self._db().execute("INSERT INTO procedure_publication_index VALUES (?,?,?,?)",
                           (binding["namespace"], binding["procedure_id"], binding["source_ref"]["sha256"],
                            binding["pin"]["process_version"]))

    def publication_count(self, namespace, procedure_id, source_file_hash):
        return self._db().execute(
            "SELECT count(*) FROM procedure_publication_index WHERE namespace=? AND procedure_id=? AND source_file_hash=?",
            (namespace, procedure_id, source_file_hash)).fetchone()[0]

    def publication_versions(self, namespace, procedure_id, source_file_hash, *, after, limit):
        return tuple(value for value, in self._db().execute(
            "SELECT version_id FROM procedure_publication_index WHERE namespace=? AND procedure_id=? "
            "AND source_file_hash=? AND version_id>? ORDER BY version_id LIMIT ?",
            (namespace, procedure_id, source_file_hash, after or "", limit)))

    def publication(self, version_id):
        row = self._db().execute("SELECT body,body_hash,file_hash FROM procedure_publication WHERE version_id=?",
                                 (version_id,)).fetchone()
        if row is None:
            return None
        binding = _checked(*row[:2])
        if binding["pin"]["process_version"] != version_id:
            raise DomainError("storage_unavailable", "Procedure publication differs from its owner version")
        return binding, row[2]
