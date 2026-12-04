"""SQLite adapter: a single process writer, explicit atomic units of work.

WAL is an adapter choice. The application and domain depend only on ports.
Durable request results, replay admission, records and events share a commit.
"""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import sqlite3
import stat
import threading
import uuid

from .domain import ArtifactRef, DomainError, Snapshot, digest, identifier, positive, sha256
from .ports import Record, RecordKind, RequestResult
from . import store_identity as identity
from . import procedure_sqlite as procedures
from .procedure_files import ProcedureObjectDirectory

IMMUTABLE = frozenset((RecordKind.PROCESS_VERSION, RecordKind.OUTPUT_COMMIT,
                       RecordKind.ARTIFACT, RecordKind.RECEIPT, RecordKind.INBOX))
SCHEMA_VERSION = 1
STATEMENTS = [
    "CREATE TABLE migration_journal (version INTEGER PRIMARY KEY, checksum TEXT NOT NULL)",
    "CREATE TABLE request_results (subject TEXT NOT NULL, request_id TEXT NOT NULL, digest TEXT NOT NULL, response TEXT NOT NULL, response_hash TEXT NOT NULL, PRIMARY KEY(subject,request_id))",
    "CREATE TABLE replay_admissions (subject TEXT NOT NULL, session TEXT NOT NULL, opcode INTEGER NOT NULL, nonce TEXT NOT NULL, expires_at_ms INTEGER NOT NULL, PRIMARY KEY(subject,session,opcode,nonce))",
    "CREATE TABLE events (sequence INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL, body_hash TEXT NOT NULL)",
]
for kind in RecordKind:
    STATEMENTS.append(f"CREATE TABLE {kind.value} (id TEXT PRIMARY KEY, version INTEGER NOT NULL CHECK(version>0), body TEXT NOT NULL, body_hash TEXT NOT NULL)")
for table in sorted(kind.value for kind in IMMUTABLE) + ["events", "request_results", "replay_admissions"]:
    for action in ("UPDATE", "DELETE"):
        STATEMENTS.append(f"CREATE TRIGGER immutable_{table}_{action.lower()} BEFORE {action} ON {table} BEGIN SELECT RAISE(ABORT,'immutable_record'); END")
SCHEMA_CHECKSUM = sha256("\n".join(STATEMENTS).encode())
FOUNDATION_VERSION = 2
FOUNDATION_STATEMENTS = [
    "CREATE TABLE owner_metadata (revision INTEGER PRIMARY KEY, body TEXT NOT NULL, body_hash TEXT NOT NULL)",
    "CREATE TABLE handoff_retirement (id TEXT PRIMARY KEY, body TEXT NOT NULL, body_hash TEXT NOT NULL)",
    "CREATE TABLE owner_identity_result (id TEXT PRIMARY KEY, body TEXT NOT NULL, body_hash TEXT NOT NULL)",
    "CREATE TABLE owner_ancestry (singleton INTEGER PRIMARY KEY CHECK(singleton=1), body TEXT NOT NULL, body_hash TEXT NOT NULL)",
    "CREATE INDEX owner_run_events ON events(json_extract(body,'$.data.run_id'),sequence)",
]
for table in ("owner_metadata", "handoff_retirement", "owner_identity_result", "owner_ancestry"):
    for action in ("UPDATE", "DELETE"):
        FOUNDATION_STATEMENTS.append(f"CREATE TRIGGER immutable_{table}_{action.lower()} BEFORE {action} ON {table} BEGIN SELECT RAISE(ABORT,'immutable_record'); END")
FOUNDATION_CHECKSUM = sha256("\n".join(FOUNDATION_STATEMENTS).encode())
SUPPORTED_VERSIONS = (SCHEMA_VERSION, FOUNDATION_VERSION, procedures.PROCEDURE_VERSION, procedures.PHYSICAL_VERSION,
                      procedures.DISCOVERY_VERSION)


def migration_history(version):
    history = [(SCHEMA_VERSION, SCHEMA_CHECKSUM)]
    if version >= FOUNDATION_VERSION:
        history.append((FOUNDATION_VERSION, FOUNDATION_CHECKSUM))
    if version >= procedures.PROCEDURE_VERSION:
        history.append((procedures.PROCEDURE_VERSION, procedures.CHECKSUM))
    if version >= procedures.PHYSICAL_VERSION:
        history.append((procedures.PHYSICAL_VERSION, procedures.PHYSICAL_CHECKSUM))
    if version >= procedures.DISCOVERY_VERSION:
        history.append((procedures.DISCOVERY_VERSION, procedures.DISCOVERY_CHECKSUM))
    return history


def _snapshot(body: str, expected_hash: str) -> Snapshot:
    value = Snapshot(body)
    if value.digest != expected_hash:
        raise DomainError("storage_unavailable", "Stored content failed its integrity check")
    return value


def _record(kind: RecordKind, row) -> Record | None:
    return None if row is None else Record(kind, row[0], row[1], _snapshot(row[2], row[3]))


def _check_record(record: Record) -> None:
    if not isinstance(record.kind, RecordKind) or not isinstance(record.value, Snapshot):
        raise DomainError("invalid_value", "Record kind and immutable value are required")
    identifier(record.record_id)
    positive(record.version, "record version")


class SQLiteTransaction:
    def __init__(self, connection: sqlite3.Connection, guard=None, procedure_directory=None):
        self._connection = connection
        self._active = True
        self._guard = guard
        self._procedure_directory = procedure_directory

    def _db(self):
        if not self._active:
            raise DomainError("storage_unavailable", "Transaction is no longer active")
        if self._guard is not None:
            self._guard()
        return self._connection

    def retirement(self, key):
        # Legacy stores cannot have retired handoffs until explicitly migrated.
        db = self._db()
        if db.execute("PRAGMA user_version").fetchone()[0] < FOUNDATION_VERSION:
            return None
        row = db.execute("SELECT body,body_hash FROM handoff_retirement WHERE id=?", (key,)).fetchone()
        return _snapshot(*row).value if row else None

    def retire(self, key, value):
        snapshot = Snapshot.of(value)
        try:
            self._db().execute("INSERT INTO handoff_retirement VALUES (?,?,?)", (key, snapshot.text, snapshot.digest))
        except sqlite3.IntegrityError as exc:
            raise DomainError("idempotency_conflict", "Handoff retirement already exists") from exc

    def store_info(self, request_id, expected=None):
        db = self._db()
        if db.execute("PRAGMA user_version").fetchone()[0] < FOUNDATION_VERSION:
            raise DomainError("identity_required", "Store requires explicit identity initialization")
        row = db.execute("SELECT body,body_hash FROM owner_metadata ORDER BY revision DESC LIMIT 1").fetchone()
        value = identity.metadata(_snapshot(*row).value) if row else None
        if value is None or (expected is not None and expected != {k: value[k] for k in ("store_id", "dataset_epoch")}):
            raise DomainError("identity_mismatch", "Requested store or dataset epoch differs")
        return identity.describe(value, request_id, ("handoff.retire", "handoff.consume", "handoff.inspect", "run.cancel", "run.effect-settlement", "version.graph", "run.observation"))

    def run_events(self, run_id):
        rows = self._db().execute("SELECT body,body_hash FROM events WHERE json_extract(body,'$.data.run_id')=? ORDER BY sequence LIMIT 10001", (run_id,)).fetchall()
        if len(rows) > 10000:
            raise DomainError("not_ready", "Complete run journal exceeds this bounded reader")
        return tuple(_snapshot(*row) for row in rows)

    def procedure_repository(self):
        db = self._db()
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version < procedures.PROCEDURE_VERSION:
            return None
        if version >= procedures.PHYSICAL_VERSION and self._procedure_directory is None:
            raise DomainError("storage_unavailable", "Procedure object directory was not selected")
        return procedures.ProcedureRepository(self._db, self._procedure_directory,
                                              discovery=version >= procedures.DISCOVERY_VERSION)

    def get(self, kind: RecordKind, record_id: str) -> Record | None:
        kind = RecordKind(kind)
        return _record(kind, self._db().execute(f"SELECT id,version,body,body_hash FROM {kind.value} WHERE id=?", (record_id,)).fetchone())

    def scan(self, kind: RecordKind, *, after: str | None = None, limit: int = 100) -> tuple[Record, ...]:
        kind = RecordKind(kind)
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise DomainError("invalid_value", "Page size must be between 1 and 1000")
        rows = self._db().execute(f"SELECT id,version,body,body_hash FROM {kind.value} WHERE id>? ORDER BY id LIMIT ?", (after or "", limit)).fetchall()
        return tuple(_record(kind, row) for row in rows)

    def insert(self, record: Record) -> None:
        _check_record(record)
        if record.version != 1:
            raise DomainError("version_conflict", "New records start at version 1")
        try:
            self._db().execute(f"INSERT INTO {record.kind.value} VALUES (?,?,?,?)", (record.record_id, record.version, record.value.text, record.value.digest))
        except sqlite3.IntegrityError as exc:
            raise DomainError("version_conflict", "Record already exists") from exc

    def replace(self, record: Record, *, expected_version: int) -> None:
        _check_record(record)
        positive(expected_version, "expected version")
        if record.kind in IMMUTABLE:
            raise DomainError("immutable_record", "Immutable records cannot be replaced")
        if record.version != expected_version + 1:
            raise DomainError("version_conflict", "Replacement must advance exactly one version")
        cursor = self._db().execute(f"UPDATE {record.kind.value} SET version=?,body=?,body_hash=? WHERE id=? AND version=?", (record.version, record.value.text, record.value.digest, record.record_id, expected_version))
        if cursor.rowcount != 1:
            raise DomainError("version_conflict", "Record version has changed")

    def request_result(self, subject_id: str, request_id: str) -> RequestResult | None:
        row = self._db().execute("SELECT digest,response,response_hash FROM request_results WHERE subject=? AND request_id=?", (subject_id, request_id)).fetchone()
        return None if row is None else RequestResult(subject_id, request_id, row[0], _snapshot(row[1], row[2]))

    def record_result(self, result: RequestResult) -> None:
        try:
            self._db().execute("INSERT INTO request_results VALUES (?,?,?,?,?)", (result.subject_id, result.request_id, result.request_digest, result.response.text, result.response.digest))
        except sqlite3.IntegrityError as exc:
            raise DomainError("idempotency_conflict", "Request result already exists") from exc

    def append_event(self, event: Snapshot) -> int:
        body = event.value
        sequence = self._db().execute("SELECT COALESCE(MAX(sequence),0)+1 FROM events").fetchone()[0]
        body["sequence"] = sequence
        stored = Snapshot.of(body)
        self._db().execute("INSERT INTO events(sequence,body,body_hash) VALUES (?,?,?)", (sequence, stored.text, stored.digest))
        return sequence

    def admit_replay(self, *, subject_id: str, session_id: str, opcode: int, nonce: str, expires_at_ms: int) -> None:
        try:
            self._db().execute("INSERT INTO replay_admissions VALUES (?,?,?,?,?)", (subject_id, session_id, opcode, nonce, expires_at_ms))
        except sqlite3.IntegrityError as exc:
            raise DomainError("replay_rejected", "Replay scope was already admitted") from exc


class SQLiteStore:
    def __init__(self, path: str | Path, *, identity_mode="legacy", expected_existing_store=None,
                 _identity_admin=False, _initial_ancestry=None):
        if identity_mode not in ("legacy", "required"):
            raise ValueError("Unknown owner identity mode")
        requested = Path(path).absolute()
        existed = requested.exists()
        existing_only = expected_existing_store is not None
        if existing_only:
            if (identity_mode != "required" or _identity_admin or _initial_ancestry is not None
                    or type(expected_existing_store) is not dict
                    or set(expected_existing_store) != {"store_id", "dataset_epoch", "activation_id"}
                    or not all(identity.uuid_text(value) for value in expected_existing_store.values())):
                raise ValueError("Existing-only opens require an exact admitted owner store")
            if not existed:
                raise DomainError("identity_required", "An existing admitted database is required")
        if _initial_ancestry is not None and (existed or identity_mode != "required"):
            raise DomainError("identity_mismatch", "Snapshot ancestry requires a fresh empty descendant")
        if requested.is_symlink():
            raise DomainError("storage_unavailable", "Database path cannot be a symbolic link")
        if not existing_only:
            requested.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = requested.parent.resolve() / requested.name
        self._mutex = threading.RLock()
        self._connection = None
        self._lock_fd = None
        self._transaction_active = False
        self._database_fd = None
        self._identity_admin = _identity_admin
        self._identity_seen = False
        self._identity_initialized = False
        self._expected_metadata = None
        self._expected_schema_version = None
        self._procedure_directory = None
        self._initial_ancestry = _initial_ancestry
        self.activation_path = Path(str(self.path) + ".activation.json")
        self.journal_path = Path(str(self.path) + ".identity-journal.json")
        try:
            # The owner selects a dedicated directory; do not chmod arbitrary parents.
            if self.path.parent.stat().st_uid != os.getuid() or self.path.parent.stat().st_mode & 0o077:
                raise DomainError("storage_unavailable", "Database directory must be owner-private")
            flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW
            self._lock_fd = os.open(str(self.path) + ".writer.lock", flags, 0o600)
            lock_stat = os.fstat(self._lock_fd)
            if not stat.S_ISREG(lock_stat.st_mode) or lock_stat.st_nlink != 1 or lock_stat.st_uid != os.getuid() or lock_stat.st_mode & 0o077:
                raise DomainError("storage_unavailable", "Writer lock must be a private regular file with one link")
            try:
                fcntl.flock(self._lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise DomainError("storage_unavailable", "Another runtime writer owns this database") from exc
            database_flags = flags | os.O_CLOEXEC | os.O_NONBLOCK
            if existing_only:
                database_flags &= ~os.O_CREAT
            if identity_mode == "required" and not existed and not _identity_admin:
                database_flags |= os.O_EXCL
            try:
                self._database_fd = os.open(self.path, database_flags, 0o600)
            except FileExistsError as exc:
                raise DomainError("identity_required", "Another initializer created this database; review its identity") from exc
            file_stat = os.fstat(self._database_fd)
            if not stat.S_ISREG(file_stat.st_mode) or file_stat.st_nlink != 1 or file_stat.st_uid != os.getuid() or file_stat.st_mode & 0o077:
                raise DomainError("storage_unavailable", "Database file must be owner-private")
            target = self.path.as_uri() + "?mode=rw" if existing_only else self.path
            self._connection = sqlite3.connect(target, uri=existing_only, timeout=5, isolation_level=None,
                                               check_same_thread=False)
            if existing_only:
                self._physical_guard()
                admitted = self._metadata()
                if admitted is None:
                    raise DomainError("identity_required", "An existing admitted database is required")
                if any(admitted[key] != value for key, value in expected_existing_store.items()):
                    raise DomainError("identity_mismatch", "Existing database differs from its exact requested owner store")
                identity.guard(self.path, admitted, self.activation_path)
            self._connection.execute("PRAGMA journal_mode=WAL")
            self._connection.execute("PRAGMA synchronous=FULL")
            self._connection.execute("PRAGMA foreign_keys=ON")
            self._connection.execute("PRAGMA busy_timeout=5000")
            if identity_mode == "required" and existed and not _identity_admin and self._db().execute("PRAGMA user_version").fetchone()[0] == 0:
                raise DomainError("identity_required", "Existing unidentified database requires an explicit plan")
            self._migrate()
            self._identity_seen = self._metadata() is not None
            if identity_mode == "required" and self._metadata() is None and not _identity_admin:
                if existed:
                    raise DomainError("identity_required", "Existing database requires a reviewed identity plan")
                self._apply_identity(self._identity_plan("initialize"))
                self._identity_seen = True
            self._expected_metadata = self._metadata()
            self._expected_schema_version = self._db().execute("PRAGMA user_version").fetchone()[0]
            self._identity_initialized = True
            self.check_integrity()
            if self._expected_schema_version >= procedures.PHYSICAL_VERSION and not self._identity_admin:
                directory = ProcedureObjectDirectory(self.path, self._expected_metadata)
                if directory.admit_existing():
                    self._settle_procedure_files(directory)
                self._procedure_directory = directory
        except BaseException:
            self.close()
            raise

    def _db(self):
        if self._connection is None:
            raise DomainError("storage_unavailable", "Store is closed")
        return self._connection

    def _migrate(self):
        db = self._db()
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version not in (0, *SUPPORTED_VERSIONS):
            raise DomainError("incompatible_version", "Database schema is not supported")
        if version == 0:
            db.execute("BEGIN IMMEDIATE")
            try:
                for statement in STATEMENTS:
                    db.execute(statement)
                db.execute("INSERT INTO migration_journal VALUES (?,?)", (SCHEMA_VERSION, SCHEMA_CHECKSUM))
                db.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise
        journal = db.execute("SELECT version,checksum FROM migration_journal ORDER BY version").fetchall()
        if journal != migration_history(version):
            raise DomainError("incompatible_version", "Migration history does not match this runtime")
        procedures.verify_extension(db)

    def _physical_guard(self):
        named, opened = self.path.lstat(), os.fstat(self._database_fd)
        if (not stat.S_ISREG(named.st_mode) or (named.st_dev, named.st_ino) != (opened.st_dev, opened.st_ino)
                or named.st_uid != os.getuid() or named.st_nlink != 1 or named.st_mode & 0o077):
            raise DomainError("identity_mismatch", "Database physical binding changed")

    def _metadata(self):
        db = self._db()
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version not in SUPPORTED_VERSIONS:
            raise DomainError("incompatible_version", "Database schema changed after opening")
        if version < FOUNDATION_VERSION:
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='owner_metadata'").fetchone():
                raise DomainError("identity_mismatch", "An identified dataset cannot fall back to a legacy schema marker")
            return None
        row = db.execute("SELECT body,body_hash FROM owner_metadata ORDER BY revision DESC LIMIT 1").fetchone()
        if row is None:
            raise DomainError("identity_mismatch", "Owner metadata is missing")
        return identity.metadata(_snapshot(*row).value)

    def _guard(self):
        self._physical_guard()
        if (self._identity_seen and self._expected_schema_version is not None and not self._identity_admin
                and self._db().execute("PRAGMA user_version").fetchone()[0] != self._expected_schema_version):
            raise DomainError("incompatible_version", "Identified store requires its admitted schema version")
        value = self._metadata()
        if self._identity_seen and value is None:
            raise DomainError("identity_mismatch", "Admitted owner metadata disappeared")
        if value is None and (self.activation_path.exists() or self.activation_path.is_symlink()):
            raise DomainError("identity_mismatch", "Legacy fallback cannot ignore a retained owner activation")
        if self._identity_initialized and not self._identity_admin and value != self._expected_metadata:
            raise DomainError("identity_mismatch", "Store identity changed; restart and explicitly rebind this process")
        if self.journal_path.exists():
            raise DomainError("identity_mismatch", "Identity transition needs explicit recovery")
        if value is not None:
            identity.guard(self.path, value, self.activation_path)

    def _usable(self):
        if self._identity_admin:
            raise DomainError("forbidden", "Offline identity administration cannot execute runtime operations")
        self._guard()

    def _fingerprint(self):
        # A consistent logical checkpoint includes WAL-resident bytes and hashes.
        db = self._db()
        tables = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
        return Snapshot.of({table: [list(row) for row in db.execute(f'SELECT * FROM "{table}" ORDER BY rowid')]
                            for table in tables}).digest

    def _identity_plan(self, operation):
        if operation not in ("initialize", "move", "restore"):
            raise DomainError("unsupported_contract", "Unsupported identity administration operation")
        self._physical_guard()
        before = self._metadata()
        if (operation == "initialize") != (before is None):
            raise DomainError("identity_mismatch", "Identity operation does not match this dataset")
        if operation != "initialize":
            # A move/restore plan must carry the existing private activation, so
            # possession of copied public DB metadata alone is insufficient.
            admitted = identity.read_private(self.activation_path)
            if (type(admitted) is not dict or set(admitted) != identity.ACTIVATION_KEYS
                    or any(admitted[k] != before[k] for k in ("store_id", "dataset_epoch", "activation_id"))
                    or admitted["metadata_sha256"] != Snapshot.of(before).digest):
                raise DomainError("identity_mismatch", "Prior activation does not match the dataset")
            old = Path(admitted["database"])
            if old != self.path and old.exists():
                raise DomainError("identity_mismatch", "Identity transition requires the previous database location to be retired")
        after = identity.new_metadata() if before is None else {**before, "activation_id": str(uuid.uuid4())}
        if operation == "restore":
            after["dataset_epoch"] = str(uuid.uuid4())
        return {"schema": "owner.store-identity-plan.v1", "service": identity.SERVICE, "operation": operation,
                "database": str(self.path), "device": self.path.stat().st_dev, "inode": self.path.stat().st_ino,
                "fingerprint": self._fingerprint(), "before": before, "after": after,
                "ancestry": self._initial_ancestry if operation == "initialize" else None}

    def identity_plan(self, operation="initialize"):
        if not self._identity_admin:
            raise DomainError("forbidden", "Identity plans require the offline administration path")
        with self._mutex:
            return self._identity_plan(operation)

    def _apply_identity(self, plan):
        if (type(plan) is not dict or set(plan) != {"schema", "service", "operation", "database", "device", "inode", "fingerprint", "before", "after", "ancestry"}
                or plan["schema"] != "owner.store-identity-plan.v1" or plan["service"] != identity.SERVICE
                or plan["operation"] not in ("initialize", "move", "restore")
                or plan["database"] != str(self.path)):
            raise DomainError("identity_mismatch", "Identity plan is invalid")
        identity.metadata(plan["after"])
        ancestry = plan["ancestry"]
        if ancestry is not None:
            if (plan["operation"] != "initialize" or type(ancestry) is not dict
                    or set(ancestry) != {"schema", "source_store_id", "source_dataset_epoch", "source_snapshot_sha256"}
                    or ancestry["schema"] != "owner.store-ancestry.v1"
                    or any(not identity.uuid_text(ancestry[k]) for k in ("source_store_id", "source_dataset_epoch"))):
                raise DomainError("identity_mismatch", "Invalid immutable snapshot ancestry")
            digest(ancestry["source_snapshot_sha256"])
        self._physical_guard()
        if (plan["device"], plan["inode"]) != (self.path.stat().st_dev, self.path.stat().st_ino):
            raise DomainError("identity_mismatch", "Identity plan names another physical database")
        if self._metadata() is not None:
            row = self._db().execute("SELECT body,body_hash FROM owner_identity_result WHERE id=?", (Snapshot.of(plan).digest,)).fetchone()
            if row:
                retained = _snapshot(*row).value
                if retained["plan"] != plan:
                    raise DomainError("identity_mismatch", "Retained identity operation differs from reviewed bytes")
                if self.journal_path.exists():
                    pending = identity.read_private(self.journal_path)
                    if pending != {"schema": "owner.store-identity-journal.v1", "plan": plan} or self._metadata() != plan["after"]:
                        raise DomainError("identity_mismatch", "Another identity operation requires recovery")
                    self._activate_identity(plan["after"])
                else:
                    self._guard()
                return retained["result"]
        if plan["before"] != self._metadata() or plan["fingerprint"] != self._fingerprint():
            raise DomainError("version_conflict", "Dataset changed after identity review")
        before, after, operation = plan["before"], plan["after"], plan["operation"]
        if ((operation == "initialize") != (before is None)
                or (before is not None and (after["store_id"] != before["store_id"]
                    or after["created_at"] != before["created_at"]
                    or after["iri_namespace"] != before["iri_namespace"]
                    or after["activation_id"] == before["activation_id"]
                    or (operation == "move" and after["dataset_epoch"] != before["dataset_epoch"])
                    or (operation == "restore" and after["dataset_epoch"] == before["dataset_epoch"])))):
            raise DomainError("identity_mismatch", "Identity transition changes the wrong ownership facts")
        if before is not None:
            admitted = identity.read_private(self.activation_path)
            if (type(admitted) is not dict or set(admitted) != identity.ACTIVATION_KEYS
                    or any(admitted.get(k) != before[k] for k in ("store_id", "dataset_epoch", "activation_id"))
                    or admitted.get("metadata_sha256") != Snapshot.of(before).digest):
                raise DomainError("identity_mismatch", "Prior activation differs from the reviewed transition")
            old = Path(admitted["database"])
            if old != self.path and old.exists():
                raise DomainError("identity_mismatch", "Previous activation location is still present")
        # Retain the exact recovery intent before either durable boundary.
        journal = {"schema": "owner.store-identity-journal.v1", "plan": plan}
        if self.journal_path.exists():
            raise DomainError("identity_mismatch", "Recover the existing identity journal first")
        identity.private_json(self.journal_path, journal)
        db = self._db()
        db.execute("BEGIN IMMEDIATE")
        try:
            if before is None:
                for statement in FOUNDATION_STATEMENTS:
                    db.execute(statement)
                db.execute("INSERT INTO migration_journal VALUES (?,?)", (FOUNDATION_VERSION, FOUNDATION_CHECKSUM))
                db.execute(f"PRAGMA user_version={FOUNDATION_VERSION}")
                if ancestry is not None:
                    ancestry_snapshot = Snapshot.of(ancestry)
                    db.execute("INSERT INTO owner_ancestry VALUES (1,?,?)", (ancestry_snapshot.text, ancestry_snapshot.digest))
            snapshot = Snapshot.of(after)
            revision = db.execute("SELECT COALESCE(MAX(revision),0)+1 FROM owner_metadata").fetchone()[0]
            db.execute("INSERT INTO owner_metadata VALUES (?,?,?)", (revision, snapshot.text, snapshot.digest))
            retained = Snapshot.of({"schema":"owner.store-identity-result.v1", "plan":plan,
                                    "result":identity.describe(after,"identity-apply")})
            db.execute("INSERT INTO owner_identity_result VALUES (?,?,?)", (Snapshot.of(plan).digest, retained.text, retained.digest))
            db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        self._activate_identity(after)
        return identity.describe(after, "identity-apply")

    def _activate_identity(self, value):
        self._physical_guard()
        identity.private_json(self.activation_path, identity.activation_for(self.path, value))
        identity.guard(self.path, value, self.activation_path)
        self.journal_path.unlink()
        fd = os.open(self.path.parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def identity_apply(self, plan):
        if not self._identity_admin:
            raise DomainError("forbidden", "Identity apply requires the offline administration path")
        with self._mutex:
            return self._apply_identity(plan)

    def identity_recover(self):
        if not self._identity_admin:
            raise DomainError("forbidden", "Identity recovery requires offline administration")
        with self._mutex:
            if not self.journal_path.exists():
                self._guard()
                current = self._metadata()
                if current is None:
                    raise DomainError("identity_required", "No committed identity operation exists")
                for row in self._db().execute("SELECT body,body_hash FROM owner_identity_result"):
                    retained = _snapshot(*row).value
                    if retained["plan"]["after"] == current:
                        return retained["result"]
                raise DomainError("identity_mismatch", "Identity activation lacks its committed operation result")
            journal = identity.read_private(self.journal_path)
            if type(journal) is not dict or set(journal) != {"schema", "plan"} or journal["schema"] != "owner.store-identity-journal.v1":
                raise DomainError("identity_mismatch", "Invalid identity recovery journal")
            plan = journal["plan"]
            self._physical_guard()
            if (type(plan) is not dict or plan.get("database") != str(self.path)
                    or (plan.get("device"), plan.get("inode")) != (self.path.stat().st_dev, self.path.stat().st_ino)):
                raise DomainError("identity_mismatch", "Recovery journal names another activation")
            current = self._metadata()
            if current == plan.get("after"):
                return self._apply_identity(plan)
            if current == plan.get("before") and self._fingerprint() == plan.get("fingerprint"):
                # Commit never occurred. Retain the same reviewed identities.
                self.journal_path.unlink()
                return self._apply_identity(plan)
            raise DomainError("identity_mismatch", "Recovery journal does not describe current database bytes")

    def identity_clone(self, destination):
        """Export an inactive read-only snapshot, never a second admitted writer."""
        if not self._identity_admin:
            raise DomainError("forbidden", "Cloning requires offline identity administration")
        with self._mutex:
            self._guard()
            source = self._metadata()
            if source is None:
                raise DomainError("identity_required", "Clone source requires owner identity")
            destination = Path(destination).absolute()
            destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            parent = destination.parent.stat()
            if parent.st_uid != os.getuid() or parent.st_mode & 0o077:
                raise DomainError("identity_mismatch", "Clone destination directory must be owner-private")
            fd = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            os.close(fd)
            target = sqlite3.connect(destination)
            try:
                self._db().backup(target)
            finally:
                target.close()
            os.chmod(destination, 0o400)
            for path in (destination, destination.parent):
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            return {"schema":"owner.readonly-clone.v1", "store_id":source["store_id"],
                    "dataset_epoch":source["dataset_epoch"], "active":False}

    def identity_descendant(self, destination):
        """Allocate an empty new owner with immutable snapshot ancestry only."""
        if not self._identity_admin:
            raise DomainError("forbidden", "Descendant initialization requires offline administration")
        with self._mutex:
            self._guard()
            source = self._metadata()
            if source is None:
                raise DomainError("identity_required", "Descendant source requires owner identity")
            destination = Path(destination).absolute()
            if destination.exists() or destination.is_symlink():
                raise DomainError("identity_mismatch", "Descendant destination must not already exist")
            ancestry = Snapshot.of({"schema":"owner.store-ancestry.v1", "source_store_id":source["store_id"],
                                    "source_dataset_epoch":source["dataset_epoch"], "source_snapshot_sha256":self._fingerprint()})
            target = SQLiteStore(destination, identity_mode="required", _initial_ancestry=ancestry.value)
            try:
                with target.transaction() as tx:
                    return tx.store_info("identity-descendant")
            finally:
                target.close()

    def _procedure_target(self, expected_store):
        self._guard()
        metadata = self._metadata()
        if metadata is None:
            raise DomainError("identity_required", "Procedure file administration requires an identified store")
        if expected_store != {k: metadata[k] for k in ("store_id", "dataset_epoch", "activation_id")}:
            raise DomainError("identity_mismatch", "Procedure file administration target changed")
        if self._transaction_active:
            raise DomainError("storage_unavailable", "Procedure file administration requires an idle writer")
        return metadata

    def _settle_procedure_files(self, directory):
        self._guard()
        db = self._db()
        directory.settle(lambda checksum: procedures.committed_file(db, checksum))

    def install_procedures(self, *, expected_store):
        """Explicit local owner migration to immutable physical Procedure files."""
        with self._mutex:
            metadata = self._procedure_target(expected_store)
            db = self._db()
            version = db.execute("PRAGMA user_version").fetchone()[0]
            procedures.verify_extension(db)
            directory = ProcedureObjectDirectory(self.path, metadata)
            if version >= procedures.PHYSICAL_VERSION:
                if not directory.admit_existing():
                    raise DomainError("storage_unavailable", "Use explicit Procedure file restore for the current dataset")
                self._settle_procedure_files(directory)
                self._procedure_directory = directory
                return
            directory.initialize()
            self._settle_procedure_files(directory)
            db.execute("BEGIN IMMEDIATE")
            try:
                self._guard()
                if version < procedures.PROCEDURE_VERSION:
                    for statement in procedures.STATEMENTS:
                        db.execute(statement)
                    db.execute("INSERT INTO migration_journal VALUES (?,?)", (procedures.PROCEDURE_VERSION, procedures.CHECKSUM))
                for statement in procedures.PHYSICAL_STATEMENTS:
                    db.execute(statement)
                db.execute("INSERT INTO migration_journal VALUES (?,?)", (procedures.PHYSICAL_VERSION, procedures.PHYSICAL_CHECKSUM))
                db.execute(f"PRAGMA user_version={procedures.PHYSICAL_VERSION}")
                repository = procedures.ProcedureRepository(self._db, directory)
                repository.files.index_legacy()
                self._index_legacy_manifests(db, repository)
                procedures.verify_extension(db)
                procedures.verify_index(db)
                self._physical_guard()
                identity.guard(self.path, metadata, self.activation_path)
                directory.check_directory()
                db.execute("COMMIT")
            except BaseException:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                if db.execute("PRAGMA user_version").fetchone()[0] == procedures.PHYSICAL_VERSION:
                    self._expected_schema_version = procedures.PHYSICAL_VERSION
                    self._procedure_directory = directory
                self._settle_procedure_files(directory)
                raise
            self._expected_schema_version = procedures.PHYSICAL_VERSION
            self._procedure_directory = directory
            self._settle_procedure_files(directory)

    def install_procedure_discovery(self, *, expected_store):
        """Explicit, activation-bound extension of the existing physical Procedure store."""
        from .procedures import ProcedureApplication

        with self._mutex:
            metadata = self._procedure_target(expected_store)
            db = self._db()
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version < procedures.PHYSICAL_VERSION:
                raise DomainError("not_ready", "Install physical Procedure storage before discovery")
            procedures.verify_extension(db)
            procedures.verify_index(db)
            directory = ProcedureObjectDirectory(self.path, metadata)
            if not directory.admit_existing():
                raise DomainError("storage_unavailable", "Restore physical Procedure files before installing discovery")
            self._settle_procedure_files(directory)
            if version == procedures.DISCOVERY_VERSION:
                self._procedure_directory = directory
                return

            db.execute("BEGIN IMMEDIATE")
            tx = SQLiteTransaction(db, self._guard, directory)
            try:
                self._guard()
                repository = procedures.ProcedureRepository(self._db, directory)
                for statement in procedures.DISCOVERY_STATEMENTS:
                    db.execute(statement)
                for binding in repository.legacy_publications():
                    namespace, procedure_id = binding["namespace"], binding["procedure_id"]
                    _, reference, _ = ProcedureApplication._get_source(
                        repository, expected_store, namespace, procedure_id, binding["source_ref"])
                    verified = ProcedureApplication._publication_data(
                        tx, repository, expected_store, namespace, procedure_id, reference, binding["pin"])
                    repository.index_publication(verified["binding"])
                db.execute("INSERT INTO migration_journal VALUES (?,?)",
                           (procedures.DISCOVERY_VERSION, procedures.DISCOVERY_CHECKSUM))
                db.execute(f"PRAGMA user_version={procedures.DISCOVERY_VERSION}")
                procedures.verify_extension(db)
                procedures.verify_index(db)
                self._physical_guard()
                identity.guard(self.path, metadata, self.activation_path)
                directory.check_directory()
                db.execute("COMMIT")
            except BaseException:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise
            finally:
                tx._active = False
                if db.execute("PRAGMA user_version").fetchone()[0] == procedures.DISCOVERY_VERSION:
                    self._expected_schema_version = procedures.DISCOVERY_VERSION
                    self._procedure_directory = directory

    @staticmethod
    def _index_legacy_manifests(db, repository):
        import base64

        for binding in repository.legacy_publications():
            reference = binding["manifest"]
            row = db.execute("SELECT body,body_hash FROM artifact WHERE id=?", (reference["content_hash"],)).fetchone()
            if row is None:
                raise DomainError("storage_unavailable", "Legacy Procedure publication lacks its retained manifest")
            artifact = _snapshot(*row).value
            if artifact["artifact"] != reference:
                raise DomainError("storage_unavailable", "Legacy Procedure publication manifest reference changed")
            try:
                raw = base64.b64decode(artifact["content_base64"], validate=True)
            except ValueError as exc:
                raise DomainError("storage_unavailable", "Legacy Procedure publication manifest is malformed") from exc
            ArtifactRef(**reference).verify(raw)
            repository.bind_manifest(binding, raw)

    def restore_procedure_objects(self, *, expected_store):
        """Verify and materialize the immutable recovery copy for one admitted epoch."""
        with self._mutex:
            metadata = self._procedure_target(expected_store)
            db = self._db()
            if db.execute("PRAGMA user_version").fetchone()[0] < procedures.PHYSICAL_VERSION:
                raise DomainError("not_ready", "Procedure physical file storage is not initialized")
            procedures.verify_extension(db)
            procedures.verify_index(db)
            directory = ProcedureObjectDirectory(self.path, metadata)
            directory.initialize()
            self._settle_procedure_files(directory)
            try:
                procedures.ProcedureFiles(self._db, directory).restore()
            finally:
                self._settle_procedure_files(directory)
            self._procedure_directory = directory

    @contextmanager
    def transaction(self):
        with self._mutex:
            db = self._db()
            self._usable()
            if self._transaction_active:
                raise DomainError("storage_unavailable", "Nested transactions are unsupported")
            directory = self._procedure_directory
            if directory is not None and directory.pending:
                self._settle_procedure_files(directory)
            tx = SQLiteTransaction(db, self._usable, directory)
            self._transaction_active = True
            try:
                db.execute("BEGIN IMMEDIATE")
                self._usable()
                yield tx
                self._usable()
                if directory is not None and directory.pending:
                    directory.check_directory()
                db.execute("COMMIT")
            except BaseException:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise
            finally:
                tx._active = False
                self._transaction_active = False
                if directory is not None and directory.pending:
                    self._settle_procedure_files(directory)

    def get(self, kind: RecordKind, record_id: str) -> Record | None:
        with self._mutex:
            self._usable()
            return SQLiteTransaction(self._db(), self._usable).get(kind, record_id)

    def events(self, *, after: int, limit: int) -> tuple[Snapshot, ...]:
        if type(after) is not int or after < 0 or type(limit) is not int or not 1 <= limit <= 1000:
            raise DomainError("invalid_value", "Invalid event cursor")
        with self._mutex:
            self._usable()
            return tuple(_snapshot(row[0], row[1]) for row in self._db().execute("SELECT body,body_hash FROM events WHERE sequence>? ORDER BY sequence LIMIT ?", (after, limit)).fetchall())

    def event_high_watermark(self) -> int:
        with self._mutex:
            self._usable()
            return self._db().execute("SELECT COALESCE(MAX(sequence),0) FROM events").fetchone()[0]

    def check_ready(self) -> None:
        with self._mutex:
            self._usable()
            journal = self._db().execute("SELECT version,checksum FROM migration_journal ORDER BY version").fetchall()
            version = self._db().execute("PRAGMA user_version").fetchone()[0]
            if journal != migration_history(version):
                raise DomainError("storage_unavailable", "Storage migration state is unavailable")
            procedures.verify_extension(self._db())
            if self._procedure_directory is not None:
                self._procedure_directory.check_directory()

    def check_integrity(self) -> None:
        with self._mutex:
            db = self._db()
            if not self._identity_admin:
                self._guard()
            if db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                raise DomainError("storage_unavailable", "SQLite integrity check failed")
            for kind in RecordKind:
                for row in db.execute(f"SELECT body,body_hash FROM {kind.value}"):
                    _snapshot(*row)
            for table, fields in (("events", "body,body_hash"), ("request_results", "response,response_hash")):
                for row in db.execute(f"SELECT {fields} FROM {table}"):
                    _snapshot(*row)
            if db.execute("PRAGMA user_version").fetchone()[0] >= FOUNDATION_VERSION:
                for table in ("owner_metadata", "handoff_retirement", "owner_identity_result", "owner_ancestry"):
                    for row in db.execute(f"SELECT body,body_hash FROM {table}"):
                        _snapshot(*row)
            procedures.verify_extension(db)
            procedures.verify_index(db)

    def close(self):
        with self._mutex:
            if self._connection is not None:
                self._connection.close()
                self._connection = None
            if self._lock_fd is not None:
                fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
                os.close(self._lock_fd)
                self._lock_fd = None
            if self._database_fd is not None:
                os.close(self._database_fd)
                self._database_fd = None
