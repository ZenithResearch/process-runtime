"""Offline reviewed identity transitions. No Runtime commands or grants execute."""
import argparse
from pathlib import Path
import stat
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
    for action in ("procedure-install", "procedure-discovery-install", "procedure-files-restore"):
        procedure = sub.add_parser(action)
        procedure.add_argument("--expected-store", required=True, metavar="PRIVATE-EXPECTED-STORE-JSON")
    args = parser.parse_args(argv)
    store = None
    try:
        if args.action.startswith("procedure-") and not stat.S_ISREG(Path(args.database).lstat().st_mode):
            raise DomainError("identity_required", "Procedure file administration requires an existing identified database")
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
        elif args.action.startswith("procedure-"):
            expected_store = read_private(args.expected_store)
            if args.action == "procedure-install":
                store.install_procedures(expected_store=expected_store)
            elif args.action == "procedure-discovery-install":
                store.install_procedure_discovery(expected_store=expected_store)
            else:
                store.restore_procedure_objects(expected_store=expected_store)
            result = {"schema": "runtime.procedure-file-admin-result.v1", "action": args.action, "store": expected_store}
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
