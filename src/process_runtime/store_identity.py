"""Owner-issued dataset identity, separate from paths and execution records.

Identity activation is explicit for an existing database. The private sidecar
binds one supported physical activation; it is not Case or execution authority.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import stat
import uuid

from .domain import DomainError, Snapshot

METADATA_SCHEMA = "owner.store-metadata.v1"
ACTIVATION_SCHEMA = "owner.store-activation.v1"
SERVICE = "process-runtime"
METADATA_KEYS = {"schema", "service", "store_id", "dataset_epoch", "activation_id", "created_at", "iri_namespace"}
ACTIVATION_KEYS = {"schema", "service", "store_id", "dataset_epoch", "activation_id", "database", "device", "inode", "metadata_sha256"}


def canonical(value):
    return Snapshot.of(value).text


def uuid_text(value):
    try:
        return type(value) is str and str(uuid.UUID(value)) == value
    except (ValueError, TypeError, AttributeError):
        return False


def metadata(value):
    if (type(value) is not dict or set(value) != METADATA_KEYS
            or value["schema"] != METADATA_SCHEMA or value["service"] != SERVICE
            or any(not uuid_text(value[key]) for key in ("store_id", "dataset_epoch", "activation_id"))
            or type(value["created_at"]) is not str
            or value["iri_namespace"] != "urn:zenith:runtime-store:" + value["store_id"] + ":"):
        raise DomainError("identity_mismatch", "Stored owner identity is invalid")
    try:
        parsed = datetime.fromisoformat(value["created_at"].replace("Z", "+00:00"))
        if parsed.utcoffset() is None:
            raise ValueError("timezone")
    except ValueError as exc:
        raise DomainError("identity_mismatch", "Stored identity timestamp is invalid") from exc
    return value


def new_metadata():
    store_id = str(uuid.uuid4())
    return {"schema": METADATA_SCHEMA, "service": SERVICE, "store_id": store_id,
            "dataset_epoch": str(uuid.uuid4()), "activation_id": str(uuid.uuid4()),
            "created_at": datetime.now(timezone.utc).isoformat(),
            "iri_namespace": "urn:zenith:runtime-store:" + store_id + ":"}


def private_json(path, value):
    """Durably replace one owner-private file without following links."""
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    parent = path.parent.stat()
    if parent.st_uid != os.getuid() or parent.st_mode & 0o077:
        raise DomainError("identity_mismatch", "Identity directory must be owner-private")
    if path.is_symlink():
        raise DomainError("identity_mismatch", "Identity file cannot be a symlink")
    temporary = path.with_name(path.name + ".staging-" + uuid.uuid4().hex)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w") as stream:
            stream.write(canonical(value) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if temporary.exists():
            temporary.unlink()


def read_private(path):
    path = Path(path)
    fd = None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or info.st_mode & 0o077 or info.st_size > 65536):
            raise DomainError("identity_mismatch", "Identity file is not owner-private")
        raw = bytearray()
        while len(raw) <= 65536:
            chunk = os.read(fd, min(8192, 65537 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
        final, named = os.fstat(fd), path.lstat()
        if (len(raw) > 65536 or (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
                != (final.st_dev, final.st_ino, final.st_size, final.st_mtime_ns, final.st_ctime_ns)
                or (named.st_dev, named.st_ino) != (info.st_dev, info.st_ino)
                or stat.S_ISLNK(named.st_mode)):
            raise DomainError("identity_mismatch", "Identity file changed during inspection")
        def pairs(items):
            result = {}
            for key, item in items:
                if key in result:
                    raise ValueError("duplicate key")
                result[key] = item
            return result
        value = json.loads(raw, object_pairs_hook=pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite")))
        Snapshot.of(value)
    except (OSError, ValueError, RecursionError) as exc:
        raise DomainError("identity_mismatch", "Owner activation is unavailable") from exc
    finally:
        if fd is not None:
            os.close(fd)
    return value


def activation_for(path, value):
    path = Path(path)
    info = path.lstat()
    return {"schema": ACTIVATION_SCHEMA, "service": SERVICE,
            **{key: value[key] for key in ("store_id", "dataset_epoch", "activation_id")},
            "database": str(path), "device": info.st_dev, "inode": info.st_ino,
            "metadata_sha256": Snapshot.of(value).digest}


def guard(path, value, activation_path):
    metadata(value)
    observed = read_private(activation_path)
    expected = activation_for(path, value)
    if type(observed) is not dict or set(observed) != ACTIVATION_KEYS or observed != expected:
        raise DomainError("identity_mismatch", "Database differs from its admitted owner activation")
    return value


def describe(value, request_id, capabilities=()):
    value = metadata(value)
    return {"schema": "owner.store-info.v1", "request_id": request_id, "service": SERVICE,
            **{key: value[key] for key in ("store_id", "dataset_epoch", "activation_id")},
            "capabilities": sorted(capabilities)}
