"""A disposable three-process walkthrough. Only fixed synthetic operations are used."""

import argparse
import json
import tempfile
from pathlib import Path

from agent.client import Agent, Operator, audit, auth
from app.files import generate
from app.models import Intent
from app.server import secret
from engine.policy import CATALOG
from scripts.local import containers, pair
from scripts.provision import provision


def announce(line):
    print(line, flush=True)


def require(condition, detail):
    if not condition:
        raise RuntimeError(detail)


def denied(response, code):
    require(
        response.status_code == 403 and response.json().get("code") == code,
        "expected denial: " + code,
    )


def effects(resource, reader):
    return resource.get("/metrics", headers=auth(reader)).raise_for_status().json()["effects"]


def exercise(issuer, resource, operator_dir, local, emit=announce):
    reader = secret(operator_dir, "reader")
    op = Operator(issuer, secret(operator_dir, "admin"))
    generate(local / "agent.pem")
    agent = Agent.local(issuer, resource, "dispatch-01", local / "agent.pem")
    invoice, tool, shipment = CATALOG
    pending = agent.register()
    require(pending.state == "pending", "pending enrollment")
    emit("01  REGISTER    dispatch-01 is pending approval")
    # In this synthetic harness the pinned value comes directly from the local key.
    op.approve(agent.pin(1))
    identity = agent.activate()
    require(identity.state == "active", "activation")
    emit("02  ACTIVATE    approved key proved possession")
    op.assign(identity, [invoice, shipment])
    denied(agent.authenticate(tool), "policy_denied")
    emit("03  DENY        unassigned summary tool refused at issuance")
    grant = agent.grant(invoice)
    read = agent.execute(grant, invoice)
    require(read.result.get("cents") == 3725 and grant.trace_id == read.trace_id, "wrong read")
    emit("04  ALLOW       invoice-42 returned USD 37.25")
    changed = Intent(agent_id=agent.name, purpose="execute", context=shipment)
    denied(
        resource.post(
            "/challenge", json=changed.model_dump(), headers=auth(grant.access_token, "Taskbound")
        ),
        "operation_mismatch",
    )
    emit("05  DENY        invoice grant refused for shipment-17")
    retired = agent.grant(shipment)
    prepared = agent.invocation(retired.access_token, shipment)
    op.revoke(agent.name, retired.jti)
    denied(agent.send(retired.access_token, prepared), "grant_inactive")
    require(effects(resource, reader) == 0, "revoked action changed state")
    emit("06  REVOKE      one grant retired before execution   /   0 writes")
    active = agent.grant(shipment)
    first = agent.execute(active, shipment)
    second = agent.execute(active, shipment)
    require(
        first.applied
        and not second.applied
        and first.receipt == second.receipt
        and effects(resource, reader) == 1,
        "retry changed state",
    )
    emit("07  COMMIT      fresh grant and retry   /   1 durable acknowledgement")
    prepared = agent.invocation(grant.access_token, invoice)
    op.revoke(agent.name)
    denied(agent.send(grant.access_token, prepared), "grant_inactive")
    emit("08  REVOKE      identity disabled   /   earlier invoice grant denied")
    events = audit(issuer, reader) + audit(resource, reader)
    codes = {e["code"] for e in events}
    require({"operation_mismatch", "grant_inactive", "policy_denied"} <= codes, "missing denial")
    correlated = {e["event"] for e in events if e["trace_id"] == retired.trace_id}
    require(
        {"grant.issue", "grant.status", "grant.revoke", "resource.execute"} <= correlated,
        "missing correlation",
    )
    emit(f"09  AUDIT       {len(events)} events   /   issuance, status and denial correlated")
    return events


def check(issuer, resource, operator_dir, emit=announce):
    reader = secret(operator_dir, "reader")
    op = Operator(issuer, secret(operator_dir, "admin"))
    require(op.lookup("dispatch-01").state == "revoked", "lost revocation")
    require(effects(resource, reader) == 1, "incorrect persisted state")
    events = audit(issuer, reader) + audit(resource, reader)
    retired = {r["trace_id"] for r in events if r["event"] == "grant.revoke"}
    refusals = {
        r["trace_id"]
        for r in events
        if r["event"] == "resource.execute" and r["code"] == "grant_inactive"
    }
    require(bool(retired & refusals), "missing incident trail")
    emit("10  RESTART     revocation, single write and audit trail verified")


def save(folder, events):
    folder.mkdir(parents=True, exist_ok=False)
    (folder / "events.jsonl").write_text(
        "".join(json.dumps(e, sort_keys=True) + "\n" for e in events), encoding="utf8", newline="\n"
    )


def run_local(out=None, emit=announce):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        provision(root / "keys")
        operator_dir = root / "keys/operator"
        with pair(root) as (issuer, resource):
            events = exercise(issuer, resource, operator_dir, root, emit)
        with pair(root) as (issuer, resource):
            check(issuer, resource, operator_dir, emit)
        if out is not None:
            save(out, events)
        return events


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--out", type=Path)
    cli.add_argument("--compose", action="store_true")
    cli.add_argument("--check-restart", action="store_true")
    args = cli.parse_args()
    if args.out and args.out.exists():
        cli.error("select a new directory")
    if args.compose:
        with containers() as (issuer, resource), tempfile.TemporaryDirectory() as folder:
            if args.check_restart:
                check(issuer, resource, Path("/vault/operator"))
            else:
                exercise(issuer, resource, Path("/vault/operator"), Path(folder))
    else:
        run_local(args.out)


if __name__ == "__main__":
    main()
