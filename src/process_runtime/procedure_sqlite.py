"""Transactional immutable file and revision storage for the Procedure owner."""
import base64
import sqlite3

from .domain import DomainError, Snapshot, sha256


PROCEDURE_VERSION = 3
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


def _checked(body, expected_hash):
    value = Snapshot(body)
    if value.digest != expected_hash:
        raise DomainError("storage_unavailable", "Procedure storage failed its integrity check")
    return value.value


def verify_extension(db):
    """Reject torn installations, missing triggers or unsupported storage layouts."""
    expected = {sql.split(" ")[2]: sql for sql in STATEMENTS}
    selected = db.execute(
        "SELECT name,sql FROM sqlite_schema WHERE name LIKE 'procedure_%' OR name LIKE 'immutable_procedure_%'"
    ).fetchall()
    active = db.execute("PRAGMA user_version").fetchone()[0] == PROCEDURE_VERSION
    if dict(selected) != (expected if active else {}):
        raise DomainError("storage_unavailable", "Procedure storage does not match its migration")


class ProcedureFiles:
    def __init__(self, connection):
        self._db = connection

    def put(self, value):
        content_hash = sha256(value)
        self._db().execute("INSERT OR IGNORE INTO procedure_file VALUES (?,?)",
                           (content_hash, base64.b64encode(value).decode("ascii")))
        if self.get(content_hash) != value:
            raise DomainError("storage_unavailable", "Conflicting procedure file identity")
        return content_hash

    def get(self, content_hash):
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


class ProcedureRepository:
    """Only the active SQLite owner transaction supplies this adapter's connection."""
    def __init__(self, connection):
        self._db = connection
        self.files = ProcedureFiles(connection)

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

    def bind_publication(self, body, projection_hash):
        snapshot = Snapshot.of(body)
        try:
            self._db().execute("INSERT INTO procedure_publication VALUES (?,?,?,?)",
                               (body["pin"]["process_version"], snapshot.text, snapshot.digest, projection_hash))
        except sqlite3.IntegrityError as exc:
            raise DomainError("version_conflict", "Procedure publication version already exists") from exc

    def publication(self, version_id):
        row = self._db().execute("SELECT body,body_hash,file_hash FROM procedure_publication WHERE version_id=?",
                                 (version_id,)).fetchone()
        if row is None:
            return None
        binding = _checked(*row[:2])
        if binding["pin"]["process_version"] != version_id:
            raise DomainError("storage_unavailable", "Procedure publication differs from its owner version")
        return binding, row[2]
