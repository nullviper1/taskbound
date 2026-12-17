"""Separate enrolled population from worker concurrency and actual request count."""

import argparse
import json
import math
import platform
import statistics
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from time import perf_counter_ns

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agent.client import Agent, Operator, auth
from app.server import secret
from engine.policy import CATALOG
from scripts.local import pair
from scripts.provision import provision


def summary(times):
    values = sorted(times)
    return {
        "count": len(times),
        "median_ms": round(statistics.median(values), 3),
        "p95_ms": round(values[math.ceil(len(values) * 0.95) - 1], 3),
        "max_ms": round(max(values), 3),
    }


def run(population, workers):
    context = CATALOG[0]
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        provision(root / "keys")
        operator = root / "keys/operator"
        with pair(root) as (issuer, resource), ThreadPoolExecutor(max_workers=workers) as pool:
            admin = Operator(issuer, secret(operator, "admin"))
            reader = secret(operator, "reader")

            def enroll(index):
                a = Agent(issuer, resource, f"billing-{index:04}", Ed25519PrivateKey.generate())
                a.register()
                admin.approve(a.pin(1))
                admin.assign(a.activate(), [context])
                return a

            start = perf_counter_ns()
            agents = list(pool.map(enroll, range(population)))
            enrolled = (perf_counter_ns() - start) / 1e9
            if (
                issuer.get("/metrics", headers=auth(reader)).raise_for_status().json()["agents"]
                != population
            ):
                raise RuntimeError("registry population mismatch")

            def one(agent):
                t0 = perf_counter_ns()
                grant = agent.grant(context)
                t1 = perf_counter_ns()
                result = agent.execute(grant, context)
                t2 = perf_counter_ns()
                if result.result.get("cents") != 3725 or result.trace_id != grant.trace_id:
                    raise RuntimeError("missing or incorrect operation")
                return ((t1 - t0) / 1e6, (t2 - t1) / 1e6, (t2 - t0) / 1e6)

            start = perf_counter_ns()
            latency = list(pool.map(one, agents))
            elapsed = (perf_counter_ns() - start) / 1e9
            grant, op, whole = zip(*latency, strict=True)
            footprints = {
                s: sum(p.stat().st_size for p in root.glob(s + ".db*"))
                for s in ("issuer", "resource")
            }
            return {
                "python": platform.python_version(),
                "platform": platform.system(),
                "agents": population,
                "workers": workers,
                "registered_in_s": round(enrolled, 3),
                "completed": len(whole),
                "operations_per_s": round(population / elapsed, 2),
                "grant": summary(grant),
                "execute": summary(op),
                "full": summary(whole),
                "database_bytes_including_wal": footprints,
            }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agents", type=int, default=500)
    parser.add_argument("--workers", type=int, default=8)
    args = parser.parse_args()
    if not 1 <= args.workers <= min(32, args.agents) or args.agents > 2000:
        parser.error("choose 1-2000 agents and up to 32 workers")
    data = run(args.agents, args.workers)
    out = Path("reports")
    out.mkdir(exist_ok=True)
    (out / "scale.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf8")
    print(json.dumps(data))


if __name__ == "__main__":
    main()
