# Operator runbook

Use one issuer process and one resource process per deployment. Keep each database on local storage with WAL and locking support. The quick demo uses synthetic data and disposable development credentials. The following manual exercise separates the signer, administrator and audit roles.

## Files and deployment

Install `requirements.lock` into a Python 3.12 environment from the repository root using `python -m pip install --require-hashes -r requirements.lock`. Use a fresh directory protected by the operating system. On POSIX set `umask 077` first. On Windows grant only the service account access to the respective credential folder. The local CLI uses unencrypted PKCS#8 key files. Production key custody requires a separate integration.

```bash
python -m scripts.provision private/keys
```

Provisioning refuses nonempty folders. This is local bootstrap tooling for disposable keys. Do it once. Distribute only the specified files. The issuer's public key is pinned through the resource folder.

| Process | Files it requires | Privilege |
| --- | --- | --- |
| Issuer | `issuer/issuer.pem`, `admin.key`, `status.key`, `reader.key` in its vault | JWT signing, registry, policy and status |
| Resource | `resource/issuer.pub`, `status.key`, `reader.key` in its vault | Local verification and authenticated status lookup |
| Administrator | `operator/admin.key` | Approve a verified key, assign, rotate and revoke |
| Auditor | `operator/reader.key` | Read audit pages and aggregate metrics only |
| Agent | Its own `worker.pem` | Sign requests for its own identity |

The synthetic walkthrough uses a combined operator folder. For separation in a deployment, distribute the administrator and reader files to different directories and accounts. A shared status credential grants status lookup only. Local file separation in one host account does not create an OS sandbox.

### Start two terminals

In the first terminal run the issuer. In the second run the receiver. Activate the same Python environment in both. These examples use POSIX shell syntax. In PowerShell set variables with `$env:TB_VAULT="private/keys/issuer"` and the equivalent assignments for the other paths and URLs.

```bash
export TB_VAULT=private/keys/issuer
export TB_DB=private/issuer.db
uvicorn app.server:issuer --factory --host 127.0.0.1 --port 8101 --no-access-log --no-proxy-headers
```

```bash
export TB_VAULT=private/keys/resource
export TB_DB=private/resource.db
export TB_ISSUER_URL=http://127.0.0.1:8101
uvicorn app.server:resource --factory --host 127.0.0.1 --port 8102 --no-access-log --no-proxy-headers
```

`TB_VAULT` and `TB_DB` are mandatory. The receiver also requires `TB_ISSUER_URL`. `TB_JSON_LOG` defaults to `1` and enables a JSON event stream on stderr alongside normal server messages. Zero disables that stream and leaves SQLite audit recording enabled. `TB_DEMO_NETWORK=1` allows fixed internal Compose service origins. Keep this unset outside the demo. The CLI takes optional `--issuer` and `--resource` origins before the subcommand. Defaults match the two local services. Requests use a fixed service origin, no redirects and no proxy environment.

For any remote use, require authenticated TLS termination, strict client access to administrative and status paths, rate limits, synchronized clocks, protected audit export and a managed signing adapter. No automated PKI, TLS termination, tenancy, directory sync or KMS integration is provided. Keep the registration endpoint on a trusted onboarding network. Public enrollment would permit name reservations and challenge-budget exhaustion.

## Manual walkthrough

### Enroll an agent

On the agent, run these commands. Retain the fingerprint from the first command and confirm it through a trusted inventory or separate authenticated channel. The second command sends only the agent ID and public key.

```bash
python -m scripts.ctl new-key --key private/worker.pem --public private/worker.pub
python -m scripts.ctl register --id billing-01 --key private/worker.pem
```

The administrator checks the registered ID, thumbprint and generation. Set `PIN` to the independently verified fingerprint. In PowerShell use `$PIN` for this shell variable. Never approve a fingerprint solely because the registration endpoint returned it.

```bash
python -m scripts.ctl lookup --vault private/keys/operator --id billing-01
python -m scripts.ctl approve --vault private/keys/operator --id billing-01 --version 1 --thumbprint "$PIN"
```

The agent activates with a fresh signature. The administrator then grants one exact catalog operation. The initial policy revision is zero.

```bash
python -m scripts.ctl activate --id billing-01 --key private/worker.pem
python -m scripts.ctl policy --id billing-01 --vault private/keys/operator --version 1 --revision 0 --allow read
```

### Exercise the assignment

```bash
python -m scripts.ctl run --id billing-01 --key private/worker.pem --action read
python -m scripts.ctl run --id billing-01 --key private/worker.pem --action ack
```

Expect 3,725 cents on the first request. The second should return HTTP 403 and `policy_denied`. The CLI exits with status 1 on HTTP refusal. A timeout, exception or generic error does not prove that the authorization gate worked. Inspect the trace. For the stateful operation, compare the receiver's durable `effects` count before and after a negative case.

Each `run` obtains a new JWT, signs the resource challenge and returns only the result, receipt, trace, grant identifier and expiry. It never prints the compact token. Use the Python client in [agent/client.py](../agent/client.py) to retain a grant in process. The [walkthrough](../scripts/demo.py) prepares an execution proof, withdraws that exact grant and presents the prepared request. It then checks the stored effects and uses a new authorized grant as a positive control.

### Correlate and withdraw

Set `TRACE` and `GRANT_ID` to the trace_id and jti from the successful call. The JTI identifies a grant to an authenticated administrator and cannot authorize an operation.

```bash
python -m scripts.ctl audit --vault private/keys/operator --trace "$TRACE"
python -m scripts.ctl metrics --vault private/keys/operator
python -m scripts.ctl revoke --vault private/keys/operator --id billing-01 --jti "$GRANT_ID"
python -m scripts.ctl audit --vault private/keys/operator > private/events.jsonl
```

Removing a token leaves other grants active. Use `--identity` in place of `--jti` to retire the identity permanently. A terminal ID cannot be reused. Replacing a policy with an empty `--allow` list removes all authority at the specified revision. The CLI accepts the symbols `read`, `call` and `ack` and expands each into the entire approved tuple. No wildcard matching occurs.

### Rotate a worker key

1. For an active identity create a new local key with `new-key` and new file names. Transfer only the public file to the administrator.
2. Run `python -m scripts.ctl rotate --vault private/keys/operator --id billing-01 --version 1 --public private/next.pub` using the currently expected version.
3. Confirm that the previous key is retired and the state is rotating. Verify the new pin independently. Repeat approval at version 2 and activate using the new private file. Query the current revision before reassigning scope. Old grants cannot be reactivated.
4. For a compromised issuer, suspend traffic, rotate the issuer key and trusted public pin together, replace service credentials and quarantine previous grants. There is no live key discovery or overlapping issuer key set.

## SIEM integration and response

Both services expose reader-protected `GET /audit?after=0&limit=100`. Pages allow 1–500 records with an optional `trace_id`. Maintain **one sequence cursor per service**. Export JSON Lines, deduplicate event IDs and keep UTC timestamps. A trace relates the grant challenge, issuance, resource challenge, holder proof, status, execution and token revocation. Identity lifecycle operations have independent traces. Link them by the registered agent identifier. Each service's sequence gives its local order. No cross-machine total order is implied.

Every record carries source, event_id, timestamp, trace_id, event, severity, code, decision and an optional agent_id and reference. The reference can be a public thumbprint, policy digest, hash of a JTI or an operation receipt. Unauthenticated malformed requests may have no agent. An allowed challenge or proof event only confirms that step. Use `resource.execute` and the stored operation result for a completed authorization. The optional policy field lists missing and failed checks. For a status outage, the resource refuses the operation and records `status_unavailable`. That is an availability failure, separate from an explicit negative status.

[Sample SIEM export](../examples/events.jsonl) contains synthetic records from a real walkthrough. SQLite is authoritative for the local decision. Structured JSON logging happens after commit. Neither store resists a privileged database rewrite. Forward to separately protected storage and monitor for export gaps.

| Signal | Operator response |
|---|---|
| `/healthz` returns 200 | Process is live. Check a synthetic end-to-end transaction separately for dependency readiness. |
| HTTP 401 | Check key, issuance time, audience, grant expiry and single-use challenge. Obtain a fresh proof. |
| HTTP 403 | Check the policy tuple, generation, role, identity and specific grant. Never treat retry as approval. |
| HTTP 409 | Re-read current version, revision and enrollment state. Resolve conflicting ownership externally. |
| HTTP 413 or 422 | Check the 16 KiB request limit, strict JSON object, exact PEM and typed contract. |
| HTTP 429 | Wait for outstanding challenges to expire and inspect the registration network. |
| HTTP 503 | Inspect status connectivity, clocks, credentials, disk space and lock contention. Resolve the dependency before retrying with a fresh proof. |

`/metrics` exposes allow and deny event counts plus identity and current grant counts on the issuer, or durable acknowledgement count on the receiver. These are event totals across all stages. Monitor actual execution decisions through the event stream.

## Backup, recovery and rollback

Store files contain identifiers, public keys, policy, token digests and event metadata. Protect backups as sensitive. Retention depends on the engagement. Expired challenges are removed on later challenge creation after a grace period. This implementation retains historical grant and audit rows. Plan capacity and rotate complete stores under your retention policy. No online history pruning or archive integrity service is included.

Quiesce both processes. The two SQLite snapshots are separate and cannot be made distributed-atomic. Use new output directories and retain a protected external copy of the manifest. The checksum file detects accidental corruption and requires external trust for adversarial integrity.

```bash
python -m scripts.recovery backup private/issuer.db private/resource.db private/snapshot
python -m scripts.recovery restore private/snapshot private/quarantine
```

The backup uses SQLite's backup API, integrity checks and foreign-key checks. The restore verifies hashes and service identity and rejects unsupported schema versions. Restore into an isolated location and require the final `QUARANTINED` marker before inspection. All challenge rows are marked used. All old identities and grants are revoked. The example preserves local effects. Reconcile decisions with independently retained SIEM records and business state before admitting any traffic. New IDs require trusted enrollment. Reconcile duplicate business actions across replacement IDs separately.

For rollback retain the previous image digest, schema-compatible backup, configuration and lockfiles. Stop traffic, preserve the failed deployment for analysis and recover an isolated copy with the compatible version. Never downgrade the live DB or restart a historical snapshot with its original authority. This first revision refuses newer database schemas and unrelated files. It has no validated multi-version migration path.

## Dependency and release checks

Direct pins are in `requirements.txt` and `requirements-dev.txt`. The corresponding universal lockfiles list the transitive inventory and accepted artifact hashes. Regenerate deliberately with `uv pip compile requirements.txt --universal --python-version 3.12 --generate-hashes --no-annotate --no-header -o requirements.lock` and repeat with the development files. Review the diff and test a clean installation. The Docker base follows `python:3.12-slim`. Pin an approved digest before operating a controlled deployment.

Use `python -m scripts.contract --check` to detect API drift. Run `python -m scripts.contract` to regenerate both specifications intentionally. [CI](../.github/workflows/ci.yml) checks source, runtime imports, generated contracts, a separate Node verifier, SARIF schema integrity, restart behavior and a disposable Compose stack. Recording uses optional dependencies in `requirements-video.txt`. With those installed and a supported monospace font, run `python -m scripts.record reports/recording` using an unused destination. The capture includes only the walkthrough's allowlisted progress events, keeps terminal timings and decodes the movie to verify frame count.
