"""Offline reviewed identity transitions. No Runtime commands or grants execute."""
import argparse
import sys

from .domain import DomainError, Snapshot
from .sqlite_store import SQLiteStore
from .store_identity import private_json, read_private


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", required=True)
    sub = parser.add_subparsers(dest="action", required=True)
    plan = sub.add_parser("plan")
    plan.add_argument("--operation", choices=("initialize", "move", "restore"), default="initialize")
    plan.add_argument("--output", required=True)
    apply = sub.add_parser("apply")
    apply.add_argument("--plan", required=True)
    sub.add_parser("recover")
    clone = sub.add_parser("clone")
    clone.add_argument("--destination", required=True)
    descendant = sub.add_parser("descendant")
    descendant.add_argument("--destination", required=True)
    args = parser.parse_args(argv)
    store = None
    try:
        store = SQLiteStore(args.database, _identity_admin=True)
        if args.action == "plan":
            result = store.identity_plan(args.operation)
            private_json(args.output, result)
        elif args.action == "apply":
            result = store.identity_apply(read_private(args.plan))
        elif args.action == "recover":
            result = store.identity_recover()
        elif args.action == "clone":
            result = store.identity_clone(args.destination)
        else:
            result = store.identity_descendant(args.destination)
        print(Snapshot.of(result).text)
    except (DomainError, OSError) as exc:
        print("Identity administration rejected: " + getattr(exc, "code", "storage_unavailable"), file=sys.stderr)
        return 1
    finally:
        if store is not None:
            store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
