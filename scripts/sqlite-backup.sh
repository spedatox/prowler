#!/usr/bin/env bash
set -euo pipefail
if [[ $# != 3 ]]; then
    echo "Usage: $0 backup|restore LIVE_DATABASE SNAPSHOT" >&2
    exit 2
fi
umask 077
exec python3 - "$@" <<'PY'
from contextlib import closing
from datetime import datetime, timezone
import os
from pathlib import Path
import sqlite3
import sys
from tempfile import mkstemp

action, live_arg, snapshot_arg = sys.argv[1:]
live, snapshot = (Path(value).resolve() for value in (live_arg, snapshot_arg))
if action not in {"backup", "restore"} or live == snapshot:
    sys.exit("Invalid operation or identical live and snapshot paths")


def copy_db(source, target, *, replace=False):
    if not source.is_file():
        sys.exit(f"Database does not exist: {source}")
    if not replace and target.exists():
        sys.exit(f"Destination already exists: {target}")
    fd, path = mkstemp(prefix=".prowler-", dir=target.parent)
    os.close(fd)
    temp = Path(path)
    try:
        with closing(sqlite3.connect(f"{source.as_uri()}?mode=ro", uri=True)) as src:
            with closing(sqlite3.connect(temp)) as dst:
                src.backup(dst)
                if dst.execute("PRAGMA integrity_check").fetchone() != ("ok",):
                    sys.exit("Snapshot integrity check failed")
        if replace:
            os.replace(temp, target)
        else:
            os.link(temp, target)
    finally:
        temp.unlink(missing_ok=True)


if action == "backup":
    copy_db(live, snapshot)
    print(f"Snapshot written: {snapshot}")
else:
    if os.environ.get("PROWLER_WRITERS_STOPPED") != "1":
        sys.exit("Stop all database writers, then set PROWLER_WRITERS_STOPPED=1")
    if any(Path(f"{live}{suffix}").exists() for suffix in ("-wal", "-shm", "-journal")):
        sys.exit("Live database has SQLite sidecar files. Resolve them before restoring.")
    if live.exists():
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        preserved = live.with_name(f"{live.name}.pre-restore-{stamp}")
        copy_db(live, preserved)
        print(f"Previous database saved: {preserved}")
    copy_db(snapshot, live, replace=True)
    print(f"Database restored: {live}")
PY
