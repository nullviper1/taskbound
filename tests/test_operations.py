import sqlite3
import time
from contextlib import closing

import pytest

from app.models import Intent
from app.server import base_url
from app.store import Store
from engine.policy import CATALOG
from scripts.ctl import parser, run
from scripts.local import pair
from scripts.provision import provision
from scripts.recovery import backup, restore
from scripts.rig import rig


def test_quarantined_restore(tmp_path):
    with rig(tmp_path) as r:
        agent = r.enrolled([CATALOG[2]])
        grant = agent.grant(CATALOG[2])
        agent.execute(grant, CATALOG[2])
        agent.invocation(grant.access_token, CATALOG[2])
    snapshot = tmp_path / "backup"
    backup(tmp_path / "issuer.db", tmp_path / "resource.db", snapshot)
    dest = tmp_path / "restore"
    restore(snapshot, dest)
    with closing(Store(str(dest / "issuer.db"), "issuer", time.time)) as issuer:
        assert issuer.metrics()["current_grants"] == 0
        assert issuer.conn.execute("SELECT state FROM agents").fetchone()[0] == "revoked"
    with closing(Store(str(dest / "resource.db"), "resource", time.time)) as resource:
        assert resource.metrics()["effects"] == 1
        assert (
            resource.conn.execute("SELECT COUNT(*) FROM challenges WHERE used=0").fetchone()[0] == 0
        )
    with pytest.raises(FileExistsError):
        restore(snapshot, dest)
    (snapshot / "resource.db").write_bytes(b"damaged")
    with pytest.raises(ValueError, match="hash mismatch"):
        restore(snapshot, tmp_path / "other")


@pytest.mark.parametrize("target", ["issuer", "resource"])
def test_audit_failure_rolls_back(lab, monkeypatch, target):
    a = lab.enrolled([CATALOG[2]])
    store = getattr(lab, target).app.state.store
    original = store.record

    def fail(attempt, decision):
        if attempt.event in ("grant.issue", "resource.execute"):
            raise sqlite3.OperationalError("simulated disk full")
        return original(attempt, decision)

    monkeypatch.setattr(store, "record", fail)
    if target == "issuer":
        proof = a.prove(Intent(agent_id=a.name, purpose="grant", context=CATALOG[2]))
        reply = lab.issuer.post("/auth/verify", json=proof.model_dump())
        assert store.metrics()["current_grants"] == 0
    else:
        g = a.grant(CATALOG[2])
        proof = a.invocation(g.access_token, CATALOG[2])
        reply = a.send(g.access_token, proof)
        assert store.metrics()["effects"] == 0
    assert reply.status_code == 503 and "simulated" not in reply.text


def test_database_roles_and_revisions(tmp_path):
    path = str(tmp_path / "state.db")
    Store(path, "resource", time.time).close()
    with pytest.raises(ValueError, match="wrong service"):
        Store(path, "issuer", time.time)
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA user_version=2")
    with pytest.raises(ValueError, match="revision"):
        Store(path, "resource", time.time)


def test_local_cli_roles(tmp_path):
    vault = tmp_path / "keys"
    provision(vault)
    with pytest.raises(FileExistsError):
        provision(vault)
    assert {p.name for p in (vault / "resource").iterdir()} == {
        "issuer.pub",
        "status.key",
        "reader.key",
    }
    key = tmp_path / "worker.pem"
    pub = tmp_path / "worker.pub"
    with pair(tmp_path) as (issuer, resource):

        def invoke(*args):
            return run(
                parser().parse_args(
                    [
                        "--issuer",
                        str(issuer.base_url),
                        "--resource",
                        str(resource.base_url),
                        *map(str, args),
                    ]
                )
            )

        worker = ["--id", "case-01", "--key", key]
        operator = ["--id", "case-01", "--vault", vault / "operator"]
        pin = invoke("new-key", "--key", key, "--public", pub)
        assert invoke("register", *worker)["thumbprint"] == pin["thumbprint"]
        invoke("approve", *operator, "--version", 1, "--thumbprint", pin["thumbprint"])
        invoke("activate", *worker)
        assert (
            invoke("policy", *operator, "--version", 1, "--revision", 0, "--allow", "call")[
                "revision"
            ]
            == 1
        )
        result = invoke("run", *worker, "--action", "call")
        assert result["result"]["isError"] is False
        invoke("revoke", *operator, "--jti", result["jti"])
        assert invoke("metrics", "--vault", vault / "operator")["issuer"]["current_grants"] == 0
        events = invoke("audit", "--vault", vault / "operator", "--trace", result["trace_id"])
        assert {e["source"] for e in events} == {"issuer", "resource"}
        invoke("revoke", *operator, "--identity")
        assert invoke("lookup", *operator)["state"] == "revoked"


@pytest.mark.parametrize(
    "bad",
    [
        "http://external.example",
        "http://issuer:8000",
        "https://host.example/path",
        "file:///dev/null",
        "https://user@host.example",
    ],
)
def test_restricted_transport(bad):
    with pytest.raises(ValueError):
        base_url(bad)
