# Verification report

## Scope

The reference environment used CPython 3.12.16 on Windows and Node.js 26.15.0. A fresh development environment was installed from the 40-package hash-locked dependency set. The optional recording dependencies are separate. The test client currently emits a Starlette deprecation warning about its HTTPX adapter. The independent loopback run uses Uvicorn and ordinary HTTP clients.

| Test | Observed result |
|---|---|
| pytest | 64 passed, including a Node.js independent check of Ed25519 compact JWS bytes, both RFC 7638 key IDs, validity and scope |
| Ruff, format, Bandit, mypy | Passed. Type checks cover the application, policy and agent packages. Bandit covers the client and operational scripts as well. |
| Single-use concurrency | Eight simultaneous verifications committed one grant. Eight simultaneous presentations of one execution proof committed one write. |
| Error and role tests | Invalid PEM, wrong key type, enrollment conflicts, signature, version, timing, missing authority, withdrawn grants, outage, malformed responses and wrong roles rejected |
| Recovery | Simulated audit write faults rolled back local issuance and execution. The quarantined restore preserved an acknowledgement and disabled old identity authority. Foreign and newer store schemas were refused. |
| Separate-process integration | The standalone CLI test exercised the two HTTP services. The recorded run exercised reboots and verified 36 correlated synthetic audit entries across both databases. |
| Output checks | The committed OpenAPI documents match generated contracts. The OASIS SARIF 2.1.0 schema accepted 14 findings. |

## Labeled cases

`python scripts/evaluate.py` uses isolated application instances, fresh ephemeral keys, a controlled clock and in-process HTTP clients. It measures resource challenge and execution calls including client signing and status lookup when those steps apply. Enrollment, initial grant issuance, scenario arrangement and audit retrieval are excluded. Earlier refusals can finish at the challenge endpoint. The clock moves for expiry cases while a monotonic counter measures elapsed time. Each fixture is run once. The nearest-rank p95 across 20 heterogeneous cases was 29.2878 ms. This small sample tests behavior, not a latency objective.

[Metrics](../examples/metrics.json) · [Decisions](../examples/decisions.json) · [Input scenarios](../fixtures/benchmark_data.json)

The positive class is an expected refusal. A missing status service produces a 503 with zero writes. It is separately labeled and must have the expected reason. The evaluator cross-checks the wire decision against the durable policy event. A different exception, an unexpected code or an incorrect write count fails the run. The fixture set cannot estimate future error rates, incident frequency or prevention effectiveness.

## Workload and repeatability

`python -m scripts.scale --agents 500 --workers 8` uses two Uvicorn processes and a separate client process. It enrolls and assigns 500 unique disposable agents before measurement. Each worker performs one grant exchange and one invoice read per assigned agent. A completed workflow includes four client requests plus one receiver-to-issuer status lookup. Every result must return the expected number of cents and match its grant trace.

| Measurement | Result |
|---|---:|
| Completed workflows | 500 of 500 |
| Worker limit | 8 |
| Enrollment and policy assignment | 7.725 s |
| Full workflow median / nearest-rank p95 / maximum | 70.083 / 96.538 / 143.782 ms |
| Completion rate | 108.75 per second |
| Issuer SQLite files including WAL and shared memory | 6,774,408 bytes |
| Resource SQLite files including WAL and shared memory | 5,107,360 bytes |

[Raw run summary](../examples/scale.json) includes component distributions. The data is from one warm local deployment. Worker count sets an upper bound on concurrent client workflows. Five hundred is the enrolled population. Storage values are point-in-time file sizes. They exclude executable and process memory. Network distance, TLS, lock contention and real downstream work can change both throughput and tails considerably.

## Reproduction

The [workflow](../.github/workflows/ci.yml) runs a smaller 32-agent smoke test for each push. The full 500-agent measurement above is local. The following optional independent schema check uses the same [pinned OASIS schema](https://github.com/oasis-tcs/sarif-spec/blob/d428b42f8d4770c02cad2978d55b17252462eb2b/sarif-2.1/schema/sarif-schema-2.1.0.json) as CI.

```bash
python scripts/evaluate.py
curl -fsSL 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/d428b42f8d4770c02cad2978d55b17252462eb2b/sarif-2.1/schema/sarif-schema-2.1.0.json' -o reports/schema.json
python -m scripts.validate_sarif reports/schema.json
```

The verifier checks the schema SHA-256 and a malformed negative control. SARIF contains one warning per refused fixture with all failed and missing gates in result properties. Findings describe synthetic authorization decisions. No source-code location or discovered vulnerability is implied.
