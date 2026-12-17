"""Offline backup and conservative recovery into a new directory only."""

import argparse
import hashlib
import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from app.files import write_new
from app.store import Store


def checksum(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def copy_checked(source, destination, service):
    with closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)) as src:
        if src.execute("PRAGMA user_version").fetchone()[0] != 1 or src.execute(
            "SELECT name FROM service"
        ).fetchall() != [(service,)]:
            raise ValueError("wrong service or schema")
        write_new(destination, b"")
        with closing(sqlite3.connect(destination)) as target:
            src.backup(target)
            if (
                target.execute("PRAGMA integrity_check").fetchall() != [("ok",)]
                or target.execute("PRAGMA foreign_key_check").fetchall()
            ):
                raise ValueError("snapshot inconsistent")


SERVICES = ("issuer", "resource")


def backup(issuer, resource, out):
    out.mkdir(mode=0o700)
    hashes = {}
    for src, name in zip([issuer, resource], SERVICES, strict=True):
        dest = out / (name + ".db")
        copy_checked(src, dest, name)
        hashes[name] = checksum(dest)
    write_new(out / "manifest.json", json.dumps(hashes, sort_keys=True).encode())


def restore(source, out):
    manifest = json.loads((source / "manifest.json").read_bytes())
    for name in SERVICES:
        if checksum(source / (name + ".db")) != manifest[name]:
            raise ValueError("snapshot hash mismatch")
    out.mkdir(mode=0o700)
    for name in SERVICES:
        dest = out / (name + ".db")
        copy_checked(source / (name + ".db"), dest, name)
        with (
            closing(Store(str(dest), name, time.time)) as store,
            store.operation("recovery.quarantine") as a,
        ):
            a.conn.execute("UPDATE challenges SET used=1")
            if name == "issuer":
                a.conn.execute("UPDATE grants SET revoked=1")
                a.conn.execute("UPDATE agents SET state='revoked',policy='[]'")
    write_new(
        out / "QUARANTINED",
        b"Reconcile external evidence and enroll new identities before reopening.\n",
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    subs = cli.add_subparsers(dest="command", required=True)
    b = subs.add_parser("backup")
    b.add_argument("issuer", type=Path)
    b.add_argument("resource", type=Path)
    b.add_argument("out", type=Path)
    r = subs.add_parser("restore")
    r.add_argument("source", type=Path)
    r.add_argument("out", type=Path)
    args = cli.parse_args()
    if args.command == "backup":
        backup(args.issuer, args.resource, args.out)
    else:
        restore(args.source, args.out)
