"""Private content-addressed Procedure files with recoverable publication staging."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import uuid

from .domain import DomainError, Snapshot, digest, sha256
from .store_identity import private_json, read_private


MAX_FILE_BYTES = 1024 * 1024
PENDING = re.compile(r"\.([a-f0-9]{64})\.([a-f0-9]{32})\.(stage|intent)\Z")
MARKER = "owner.json"
OPEN_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
OPEN_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
CREATE_FILE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


def _fail(message):
    raise DomainError("storage_unavailable", message)


def _identity(info):
    return info.st_dev, info.st_ino


def _witness(info):
    return (*_identity(info), info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _private_file(info, *, links=1):
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_mode & 0o077 or info.st_nlink not in range(1, links + 1)):
        _fail("Procedure object storage contains an unsafe file")


def _safe_directory(path):
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077
            or path.resolve() != path):
        _fail("Procedure object storage must be an owner-private physical directory")
    return _identity(info)


def _named(directory, name):
    try:
        return os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _write(directory, name, raw, *, seal=False):
    fd = os.open(name, CREATE_FILE, 0o600, dir_fd=directory)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        if seal:
            os.fchmod(stream.fileno(), 0o400)
        os.fsync(stream.fileno())
        return os.fstat(stream.fileno())


def _read(directory, name, *, limit=MAX_FILE_BYTES, immutable=False):
    try:
        fd = os.open(name, OPEN_FILE, dir_fd=directory)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        _private_file(before)
        if immutable and before.st_mode & 0o222:
            _fail("Procedure object is writable after publication")
        if before.st_size > limit:
            _fail("Procedure object exceeds its retained file bound")
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        named = _named(directory, name)
        if (named is None or _witness(named) != _witness(before) or _witness(after) != _witness(before)
                or len(raw) != before.st_size):
            _fail("Procedure object changed during its exact read")
        return raw


class ProcedureObjectDirectory:
    """One owner's physical archive; the SQLite writer lock is the write fence."""
    def __init__(self, database, metadata):
        self.root = Path(database).with_name(Path(database).name + ".procedure-objects-" + metadata["dataset_epoch"])
        self.owner = {"schema": "runtime.procedure-object-directory.v1",
                      "store_id": metadata["store_id"], "dataset_epoch": metadata["dataset_epoch"]}
        self._admitted = None
        self.pending = False

    def admitted(self):
        return self._admitted is not None

    @staticmethod
    def filename(content_hash):
        return digest(content_hash) + ".blob"

    def admit_existing(self):
        try:
            bound = _safe_directory(self.root)
        except FileNotFoundError:
            return False
        if read_private(self.root / MARKER) != self.owner or _safe_directory(self.root) != bound:
            _fail("Procedure object directory belongs to a different dataset")
        self._admitted = bound
        return True

    def initialize(self):
        if self.admit_existing():
            return
        parent = self.root.parent
        bound = _safe_directory(parent)
        try:
            with tempfile.TemporaryDirectory(prefix="." + self.root.name + ".bootstrap-", dir=parent) as temporary:
                candidate = Path(temporary)
                private_json(candidate / MARKER, self.owner)
                fd = os.open(parent, OPEN_DIR)
                try:
                    if _identity(os.fstat(fd)) != bound or _safe_directory(parent) != bound:
                        _fail("Procedure object parent changed during setup")
                    if _named(fd, self.root.name) is not None:
                        _fail("Procedure object directory was concurrently created")
                    os.rename(candidate.name, self.root.name, src_dir_fd=fd, dst_dir_fd=fd)
                    os.fsync(fd)
                finally:
                    os.close(fd)
        except OSError as exc:
            raise DomainError("storage_unavailable", "Procedure object directory initialization failed") from exc
        if not self.admit_existing():
            _fail("Procedure object directory was not durably admitted")

    @contextmanager
    def _directory(self):
        fd = None
        try:
            if self._admitted is None or _safe_directory(self.root) != self._admitted:
                _fail("Procedure object directory is unavailable or changed")
            fd = os.open(self.root, OPEN_DIR)
            if _identity(os.fstat(fd)) != self._admitted or _safe_directory(self.root) != self._admitted:
                _fail("Procedure object directory changed after admission")
            yield fd
        except OSError as exc:
            raise DomainError("storage_unavailable", "Procedure object file operation was interrupted") from exc
        finally:
            if fd is not None:
                os.close(fd)

    def check_directory(self):
        with self._directory():
            pass

    def read(self, content_hash):
        with self._directory() as fd:
            return self._payload(fd, content_hash)

    def _payload(self, fd, content_hash):
        raw = _read(fd, self.filename(content_hash), immutable=True)
        if raw is not None and sha256(raw) != content_hash:
            _fail("Procedure object differs from its exact digest")
        return raw

    def publish(self, raw):
        if type(raw) is not bytes or len(raw) > MAX_FILE_BYTES:
            _fail("Procedure object bytes exceed their supported file bound")
        content_hash = sha256(raw)
        name = self.filename(content_hash)
        with self._directory() as fd:
            existing = self._payload(fd, content_hash)
            if existing is not None:
                if existing != raw:
                    _fail("Procedure object bytes conflict with their retained file")
                return content_hash
            prefix = f".{content_hash}.{uuid.uuid4().hex}"
            stage, intent = prefix + ".stage", prefix + ".intent"
            self.pending = True
            staged = _write(fd, stage, raw, seal=True)
            intent_bytes = Snapshot.of({"sha256": content_hash, "device": staged.st_dev, "inode": staged.st_ino,
                                        "byte_length": len(raw)}).text.encode()
            _write(fd, intent, intent_bytes)
            os.fsync(fd)
            # The intent and stage must reach disk before an immutable filename
            # can appear. No path that already exists is ever replaced.
            os.link(stage, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
            os.unlink(stage, dir_fd=fd)
            os.fsync(fd)
            if self._payload(fd, content_hash) != raw or _safe_directory(self.root) != self._admitted:
                _fail("Procedure object failed its durable publication readback")
        return content_hash

    def settle(self, committed):
        """Keep every committed file and discard only recoverable operation staging."""
        if not self.admitted():
            return
        with self._directory() as fd:
            names = os.listdir(fd)
            intents = [name for name in names if PENDING.fullmatch(name) and name.endswith(".intent")]
            for name in intents:
                self._settle_intent(fd, name, committed)
            for name in names:
                if PENDING.fullmatch(name) and name.endswith(".stage"):
                    info = _named(fd, name)
                    if info is not None:
                        _private_file(info)
                        os.unlink(name, dir_fd=fd)
            if intents or any(PENDING.fullmatch(name) for name in names):
                os.fsync(fd)
        self.pending = False

    def _settle_intent(self, fd, intent, committed):
        match = PENDING.fullmatch(intent)
        content_hash = match[1]
        stage = intent[:-len(".intent")] + ".stage"
        final_name = self.filename(content_hash)
        final = _named(fd, final_name)
        stage_info = _named(fd, stage)
        raw = _read(fd, intent, limit=1024)
        if final is not None:
            _private_file(final, links=2)
            try:
                expected = json.loads(raw)
                actual = {"sha256": content_hash, "device": final.st_dev, "inode": final.st_ino, "byte_length": final.st_size}
                if expected != actual or Snapshot.of(expected).text.encode() != raw:
                    raise ValueError("intent")
            except (ValueError, TypeError) as exc:
                raise DomainError("storage_unavailable", "Procedure staging intent does not own the exact final file") from exc
            if stage_info is not None and _identity(stage_info) != _identity(final):
                _fail("Procedure staging name changed after linking")
        if stage_info is not None:
            _private_file(stage_info, links=2 if final is not None else 1)
            os.unlink(stage, dir_fd=fd)
        if final is not None:
            if self._payload(fd, content_hash) is None:
                _fail("Procedure staging lost its immutable file")
            if not committed(content_hash):
                os.unlink(final_name, dir_fd=fd)
        elif committed(content_hash):
            _fail("Committed Procedure file is missing after recovery")
        # Make removal of the unpublished file durable before discarding the
        # only witness that distinguishes it from an unrelated retained file.
        os.fsync(fd)
        os.unlink(intent, dir_fd=fd)
