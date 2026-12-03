"""Transactional immutable file and revision storage for the Procedure owner."""
import base64
import sqlite3

from .domain import DomainError, Snapshot, sha256
from .procedure_files import ProcedureObjectDirectory


PROCEDURE_VERSION = 3
PHYSICAL_VERSION = 4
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
    expected = {sql.split(" ")[2]: sql for sql in statements}
    selected = db.execute(
        "SELECT name,sql FROM sqlite_schema WHERE name LIKE 'procedure_%' OR name LIKE 'immutable_procedure_%'"
    ).fetchall()
    if dict(selected) != expected:
        raise DomainError("storage_unavailable", "Procedure storage does not match its migration")


def verify_index(db):
    if db.execute("PRAGMA user_version").fetchone()[0] < PHYSICAL_VERSION:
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
    def __init__(self, connection, directory=None):
        self._db = connection
        self.files = ProcedureFiles(connection, directory)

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

    def append_source(self, body, projection_hash):
        snapshot = Snapshot.of(body)
        try:
            self._db().execute("INSERT INTO procedure_revision VALUES (?,?,?,?,?,?)",
                               (body["namespace"], body["procedure_id"], body["source_version"],
                                snapshot.text, snapshot.digest, projection_hash))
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

    def publication(self, version_id):
        row = self._db().execute("SELECT body,body_hash,file_hash FROM procedure_publication WHERE version_id=?",
                                 (version_id,)).fetchone()
        if row is None:
            return None
        binding = _checked(*row[:2])
        if binding["pin"]["process_version"] != version_id:
            raise DomainError("storage_unavailable", "Procedure publication differs from its owner version")
        return binding, row[2]
