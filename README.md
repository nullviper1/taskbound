# Taskbound

**Give an agent five minutes of authority for one exact task. Check that authority again where the work happens.**

## A grant for the wrong shipment

A grant for one shipment cannot authorize a different shipment. The local test checks the HTTP response and counts writes to the resource.

```text
Request names a different shipment.
403 operation_mismatch writes 0
```

<details>
<summary>Reproduce this example</summary>

Run from the repository root with the development dependencies installed. This example uses synthetic data.

```bash
python - <<'PY'
import json
from pathlib import Path
from scripts.evaluate import exercise
cases = json.loads(Path('fixtures/benchmark_data.json').read_bytes())
case = next(c for c in cases if c['id'] == 'wrong-object')
print(case['description'])
result = exercise(case)
print(result['status'], result['code'], 'writes', result['writes'])
PY
```

</details>

A billing agent may read an invoice. Can it acknowledge a shipment using that same permission? What if an operator withdraws permission after the agent prepares its request?

Taskbound answers both questions at the receiving service. A separate issuer signs an Ed25519 JWT. The resource verifies the grant with a pinned public key, checks a fresh proof from the enrolled agent, and queries current authorization before committing an operation. The issued token alone is insufficient.

[Walkthrough](#run-the-walkthrough) · [Design and threats](docs/design.md) · [Manual enrollment](docs/operations.md) · [Verification report](docs/verification.md) · [Release and video](https://github.com/nullviper1/taskbound/releases/tag/v1.0.0)

![Ten steps from enrollment to a verified restart showing zero writes after a withdrawal and one durable acknowledgement after a permitted retry](docs/walkthrough.png)

## Run the walkthrough

Use Python 3.12. The command starts two disposable HTTP servers on random loopback ports, generates independent keys, runs the client and restarts both services. It makes no external API calls. The demo uses temporary files and publishes only synthetic event fields into the chosen output directory.

```bash
git clone https://github.com/nullviper1/taskbound.git
cd taskbound
python -m venv .venv
source .venv/bin/activate
python -m pip install --require-hashes -r requirements.lock
python -m scripts.demo --out reports/first
```

On Windows use `py -3.12 -m venv .venv` and `.\.venv\Scripts\Activate.ps1` before the install and demo commands. Choose an unused output folder for each run or omit `--out`. Inspect `reports/first/events.jsonl`. A successful run ends with a restart check. [Sample events](examples/events.jsonl) show a complete run.

### Case study — withdrawing dispatch access

1. The operator approves the fingerprint for `dispatch-01`. The agent proves possession and receives two assignments. The issuer refuses an unassigned tool request.
2. A JWT for the invoice read returns USD 37.25. Presenting it for an acknowledgement fails at the receiver's context check.
3. A correctly scoped shipment request is prepared. The operator retires just that grant. The receiving service checks current status, rejects the prepared operation and confirms **zero writes**.
4. A fresh grant succeeds. An authorized retry with a new proof returns the original receipt. The database contains **one acknowledgement**.
5. Identity revocation blocks an earlier invoice grant. Restarting both processes preserves the withdrawal, the single write and the event trail.

Local verification alone would allow a signed grant to remain usable until expiry. A live status query shortens the withdrawal window at the cost of a network dependency. If status is unavailable the receiver refuses the action. A request that has already passed the final online check can still complete.

## Architecture

```mermaid
flowchart LR
    O[Trusted operator] -->|approve fingerprint and assign tuples| I[Issuer]
    A[Agent with local Ed25519 key] -->|signed task challenge| I
    I -->|300 second Ed25519 JWT| A
    I --> D[(Registry and issuer audit)]
    A -->|JWT plus signed execution challenge| R[Resource service]
    K[Pinned issuer public key] --> R
    R -->|authenticated status query| I
    R -->|atomic receipt and audit| E[(Local resources)]
    D --> X[Correlated JSONL export]
    E --> X
```

The issuer and resource have separate databases. The receiver has no issuer signing key. [Design and acceptance criteria](docs/design.md) document the lifecycle, protocol, trust assumptions and negative cases. [Issuer OpenAPI](docs/issuer.openapi.json) and [resource OpenAPI](docs/resource.openapi.json) are generated from the HTTP contracts.

| Task | Resource | Action | Demonstrated boundary |
| --- | --- | --- | --- |
| `month-end` | `invoice-42` | `read` | Parameterized SQLite lookup |
| `case-note` | `summary-tool` | `call` | Fixed synthetic MCP-style result |
| `delivery` | `shipment-17` | `ack` | Idempotent internal API acknowledgement |

Assignments match the full tuple, including `urn:taskbound:workbench` as audience. The only scope is `resource:action`. A task is an approved operation class paired with a specific resource. The service has no natural-language intent classifier. A grant can authorize repeated proofs for the same tuple until expiry or withdrawal. The three examples never execute arbitrary SQL, load third-party tools or call an external business API.

### What gets signed

- **Agent proof.** The client signs the ASCII bytes `Taskbound/1`, a line feed and the full challenge serialized as compact, sorted-key JSON including nulls. A 256-bit single-use server nonce expires in at most 60 seconds. The execution envelope additionally binds the SHA-256 digest of the complete JWT.
- **Issuer grant.** The JOSE algorithm is pinned to `Ed25519` under [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html). The untrusted header cannot select a key. The resource checks type, key ID, issuer, subject and client ID, audience, JTI, scope, context, time bounds, key version, policy revision, trace and holder thumbprint. The enrolled key is bound through `cnf.jkt`. Time is in whole UTC seconds with no positive expiry leeway.
- **Online status.** The receiver sends the JTI, exact token digest and a fresh query identifier using a dedicated credential. A matching response must affirm that the grant, agent, key generation and policy revision are current. The receiver checks expiry again before the effect. Status responses are never cached.

The JWT uses access-token conventions. The two signed challenges are an application-specific proof protocol. Generic OAuth or DPoP clients require an adapter. [Python client](agent/client.py) · [Verification code](app/resource.py) · [Protocol references](docs/design.md#protocol)

## Five explainable gates

| Rule | Risk points | Required evidence |
| --- | ---: | --- |
| R1 | 20 | Trusted identity or signed subject for the decision stage |
| R2 | 25 | Possession of the enrolled agent key |
| R3 | 15 | Fresh, unconsumed challenge and applicable time bounds |
| R4 | 20 | Exact authorized task, audience, resource, action and scope |
| R5 | 20 | Current authority in the registry |

The decision requires all five checks. Each failed or missing check adds its full weight to a 0–100 explanation. Gates skipped after an early refusal remain missing. An intermediate challenge or proof can succeed without granting resource access. Look for `resource.execute` to confirm execution. The [policy module](engine/policy.py) and [labeled cases](fixtures/benchmark_data.json) make these distinctions reviewable.

## Measured results

On Windows with CPython 3.12.16, the clean installation passed **64 tests**. The synthetic decision set contained 14 expected refusals and 6 expected allows. The scores below describe that regression set only. The unavailable-status case counts as a required fail-closed refusal and retains a distinct HTTP 503 reason.

```json
{"cases": 20, "tp": 14, "tn": 6, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0, "p95_ms": 29.2878, "unexpected_codes_or_effects": []}
```

In a separate loopback run, **500 enrolled agents** each requested a grant and executed a verified read using an eight-worker pool. All 500 completed. Throughput was 108.75 completed workflows per second. Enrollment took 7.725 seconds before the timed workload.

| HTTP phase | Median ms | p95 ms | Maximum ms |
| --- | ---: | ---: | ---: |
| Get a grant | 21.581 | 35.556 | 54.897 |
| Execute with online status | 48.819 | 65.457 | 105.254 |
| Full workflow | 70.083 | 96.538 | 143.782 |

[Full methodology and limitations](docs/verification.md) · [Per-case outcomes](examples/decisions.json) · [Scale results](examples/scale.json) · [SARIF](examples/findings.sarif)

```bash
python -m pip install --require-hashes -r requirements-dev.lock
python -m pytest -q
ruff check .
ruff format --check .
mypy
bandit -q -r app agent engine scripts
python -m scripts.contract --check
python scripts/evaluate.py
python -m scripts.scale --agents 500 --workers 8
```

Install Node.js for the independent JWS test. It is required in CI. The benchmark runner exits unsuccessfully for a changed classification, reason or write count.

## Run isolated containers

From the repository root use Docker Compose v2 with a **fresh project name** and empty volumes. No host ports are published. The network is internal. The provisioner creates development credentials once. The demo runs separately from the issuer and resource.

```bash
docker compose build issuer
docker compose run --rm provision
docker compose up -d --wait issuer resource
docker compose run --rm demo
docker compose restart issuer resource
docker compose run --rm demo --check-restart
docker compose down
```

Set `COMPOSE_PROJECT_NAME` to a new value for each fresh walkthrough. The named volumes survive `down`. Never repeat provisioning against real or populated volumes. For separate role terminals, credential distribution, evidence export, recovery and incident handling see the [operator runbook](docs/operations.md).

## Threat model and limits

| Concern | Enforcement | Residual exposure |
| --- | --- | --- |
| Unapproved enrollment | Operator checks a fingerprint and generation, then agent proves possession | Independent key verification and admission controls are essential |
| Reused proof | Transactional nonce consumption at each service | A lost response requires a new proof |
| Excess scope | Fixed catalog, strict signed claims and exact tuple match | The operator must assign the correct business authority |
| Withdrawn access | Immediate online check before action | Status availability and the in-flight decision window |
| Duplicate writes | One acknowledgement per agent and shipment plus durable receipt | Replacement identities require business reconciliation |
| Sensitive audit data | Structured allowlisted events and dedicated reader | IDs are sensitive. Privileged database edits need external detection. |

This is a single-host reference implementation. The demonstration does not establish multi-region performance, multi-instance consistency, production perimeter controls or human identity verification. It uses a synthetic tool response, local secrets and a small catalog. No real enterprise services or live MCP servers are contacted.

## Motivation and origins

[NIST's agent identity concept paper](https://csrc.nist.gov/pubs/other/2026/02/05/accelerating-the-adoption-of-software-and-ai-agent/ipd) raises how an agent demonstrates authority for a specific action. [Okta's 2026 security leadership survey](https://www.okta.com/newsroom/articles/global-ciso-insights-2026/) describes concerns about excessive agent privileges. [YC's interest in locally deployed AI](https://www.ycombinator.com/rfs) informed the self-hosted design. Taskbound requires a reachable local issuer but no cloud identity provider.

[Attribution](NOTICE.md) describes the reused identity foundation and changes. [MIT license](LICENSE).
