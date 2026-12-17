"""Measure real endpoint decisions on the fixed synthetic scenarios."""

import json
import math
import sys
from pathlib import Path
from time import perf_counter_ns

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agent.client import audit, auth
from app.crypto import pem
from app.models import Context, Intent
from engine.reports import sarif
from scripts.demo import effects
from scripts.rig import rig

ROOT = Path(__file__).resolve().parents[1]


def exercise(item):
    scenario = item["scenario"]
    context = Context.model_validate(
        {k: item[k] for k in ("task", "audience", "action", "resource")}
    )
    with rig(offline=scenario == "offline") as r:
        agent = r.enrolled([context], item["agent_id"])
        grant = agent.grant(context)
        token = grant.access_token
        if scenario == "retry":
            agent.execute(grant, context)
        if scenario == "other-retired":
            r.operator.revoke(agent.name, agent.grant(context).jti)
        if scenario in {"age-299", "age-300"}:
            r.now[0] += int(scenario.split("-")[1])
        changes = {
            "task": "reschedule",
            "resource": "shipment-18",
            "action": "read",
            "audience": "urn:taskbound:archive",
        }
        if scenario == "agent":
            r.enrolled([context], "alternate")
        who = "alternate" if scenario == "agent" else agent.name
        context = context.model_copy(
            update={scenario: changes[scenario]} if scenario in changes else {}
        )
        intent = Intent(agent_id=who, purpose="execute", context=context)
        start = perf_counter_ns()
        try:
            proof = agent.invocation(token, context) if who == agent.name else None
            if proof is None:
                response = r.resource.post(
                    "/challenge", headers=auth(token, "Taskbound"), json=intent.model_dump()
                )
                response.raise_for_status()
                raise RuntimeError("unexpected cross-identity challenge")
        except httpx.HTTPStatusError as exc:
            reply = exc.response
            end = perf_counter_ns()
            elapsed = end - start
        else:
            split = perf_counter_ns()
            if scenario == "holder":
                proof = proof.model_copy(
                    update={"public_key": pem(Ed25519PrivateKey.generate().public_key())}
                )
            if scenario == "malformed":
                proof = proof.model_copy(update={"signature": "%invalid"})
            if scenario == "aged-proof":
                r.now[0] += 60
            if scenario == "duplicate":
                agent.send(token, proof).raise_for_status()
            if scenario == "revoked":
                r.operator.revoke(agent.name, grant.jti)
            if scenario == "disabled":
                r.operator.revoke(agent.name)
            if scenario == "policy":
                r.operator.assign(r.operator.lookup(agent.name), [])
            resume = perf_counter_ns()
            reply = agent.send(token, proof)
            elapsed = split - start + perf_counter_ns() - resume
        last = audit(r.resource, r.reader)[-1]
        outcome = "allow" if reply.status_code == 200 else "deny"
        code = reply.json().get("code", "ok")
        if (
            last["decision"] != outcome
            or last["code"] != code
            or last["policy"]["decision"] != outcome
        ):
            raise RuntimeError("response and durable audit disagree")
        return {
            "id": item["id"],
            "code": code,
            "status": reply.status_code,
            "writes": effects(r.resource, r.reader),
            "elapsed_ms": round(elapsed / 1e6, 4),
            **last["policy"],
        }


def evaluate():
    items = json.loads((ROOT / "fixtures/benchmark_data.json").read_bytes())
    if len(items) != 20 or len({i["id"] for i in items}) != 20:
        raise ValueError("require 20 distinct cases")
    results = [exercise(item) for item in items]
    counts = {"tp": 0, "tn": 0, "fp": 0, "fn": 0}
    mismatches = []
    for item, result in zip(items, results, strict=True):
        outcome = result["decision"]
        counts[
            ("t" if outcome == item["expected"] else "f") + ("p" if outcome == "deny" else "n")
        ] += 1
        if result["code"] != item["code"] or result["writes"] != item["writes"]:
            mismatches.append(item["id"])
    tp = counts["tp"]
    p = tp / max(1, tp + counts["fp"])
    r = tp / max(1, tp + counts["fn"])
    times = sorted(row["elapsed_ms"] for row in results)
    return {
        "cases": len(items),
        **counts,
        "precision": p,
        "recall": r,
        "f1": 2 * p * r / (p + r) if p + r else 0,
        "p95_ms": times[math.ceil(len(times) * 0.95) - 1],
        "unexpected_codes_or_effects": mismatches,
    }, results


if __name__ == "__main__":
    metrics, decisions = evaluate()
    out = ROOT / "reports"
    out.mkdir(exist_ok=True)
    for filename, value in [
        ("metrics.json", metrics),
        ("decisions.json", decisions),
        ("findings.sarif", sarif(decisions)),
    ]:
        (out / filename).write_text(json.dumps(value, indent=2) + "\n", encoding="utf8")
    print(json.dumps(metrics))
    sys.exit(int(bool(metrics["fp"] or metrics["fn"] or metrics["unexpected_codes_or_effects"])))
