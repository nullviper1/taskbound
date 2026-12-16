# Taskbound design and acceptance contract

## Decision and boundaries

Should an enrolled automation worker be allowed to perform one named operation for a specific task right now? The issuer authorizes an exact tuple. A separate resource process makes the final decision at its local data boundary. A grant may be used more than once within five minutes. Each invocation needs fresh proof from the original key holder.

A trusted operator verifies an agent ID and public key fingerprint by an independent channel. An agent controls its own signing key. The issuer controls a different signing key and a SQLite registry. The receiving service gets just the issuer public key, its own SQLite file and a credential limited to status checks. An auditor can read both event streams. The operator, application hosts, configured clocks, trust distribution and secure transport are trusted. All wire fields, including token headers and claimed identities, are untrusted.

```mermaid
flowchart LR
  Operator -->|approve pin, exact policy, revoke| Issuer
  Agent -->|public key, signed challenge| Issuer
  Issuer -->|five minute JWT| Agent
  Issuer --> Registry[(Issuer SQLite)]
  Agent -->|JWT plus fresh key proof| Resource
  Resource -->|authenticated status query| Issuer
  Resource --> Local[(Synthetic records and receipts)]
  Registry --> Auditor
  Local --> Auditor
  Auditor -->|correlated JSON lines| SIEM
```

The database read, MCP tool result and internal API acknowledgement are bounded synthetic examples. There are no arbitrary queries, plugin loading, outbound tool calls, model inference, OAuth discovery or general-purpose delegated authority. Transport security for remote installations is an operator responsibility.

## Lifecycle

```mermaid
stateDiagram-v2
  [*] --> Pending: register a new ID and public key
  Pending --> Approved: admin compares ID, version and thumbprint
  Approved --> Active: agent proves possession for activation
  Active --> Rotating: admin replaces pin and retires previous generation
  Rotating --> Approved: admin verifies new fingerprint
  Active --> Revoked: admin revokes
  Rotating --> Revoked: admin revokes
  Approved --> Revoked: admin revokes
  Pending --> Revoked: admin revokes
  Revoked --> [*]
```

Registration reserves a unique name. It conveys no access. An administrator can reject an unsolicited enrollment by revoking its ID. No name recycling. Rotation takes an expected version, retires old challenges and grants, removes policy and requires explicit new approval, activation and assignment. Policy changes invalidate outstanding grants and pending authorization challenges. Individual token revocation leaves other grants alone. Terminal revocation persists across restarts. Compromised or lost administrator credentials require operator rotation out of band.

## Protocol

```mermaid
sequenceDiagram
  participant A as Agent
  participant I as Issuer
  participant R as Resource
  A->>I: Register ID and public key
  Note over I: Operator approves exact pin and version
  A->>I: Request activation challenge, sign and verify
  Note over I: Operator grants exact task tuple
  A->>I: Request challenge for that tuple
  I-->>A: Nonce, version, expiry, purpose, context, trace
  A->>I: Echo envelope and Ed25519 signature
  I-->>A: Single task JWT, 300 seconds
  A->>R: Present JWT and intended operation
  Note over R: Verify JWT and compare requested tuple
  R-->>A: Fresh operation challenge bound to token hash
  A->>R: JWT, public key and signed envelope
  R->>I: Check exact token digest and grant ID
  I-->>R: Current status with request binding
  alt valid, active and fresh
    R->>R: Commit operation and local audit together
    R-->>A: Result and trace
  else denied or unavailable
    R-->>A: Safe error, no operation
  end
```

The signed message uses a fixed protocol domain plus compact sorted-key JSON of the entire server envelope including nulls. Context includes task, audience, resource and action. Requests for the resource also bind the exact compact token digest. A random 256-bit nonce doubles as the challenge ID. Challenges expire at 60 seconds or earlier on token expiry. A matching attempt consumes the nonce under an immediate SQLite transaction. An invalid signature requires a new challenge. Signers must check context and issuer/resource intent before signing.

JWT profile uses the fully specified JOSE `Ed25519` algorithm with an explicitly provisioned public key, its thumbprint as key ID and `at+jwt` type. Require iss, sub, client_id, aud, jti, iat, nbf, exp, task, resource, action, scope, key version, policy revision, trace and cnf.jkt. No algorithm negotiation. Use one audience and one scope. Restrict validity to [iat, iat + 300) with nbf equal to iat. The holder proof follows the sender-constraint principle with an application-specific nonce protocol. It is neither an OAuth server nor an RFC 9449 DPoP implementation.

Design references include [JWT best practices](https://www.rfc-editor.org/rfc/rfc8725.html), [access-token claims](https://www.rfc-editor.org/rfc/rfc9068.html), [proof of possession](https://www.rfc-editor.org/rfc/rfc9449.html), [JWK thumbprints](https://www.rfc-editor.org/rfc/rfc7638.html) and [fully specified JOSE identifiers](https://www.rfc-editor.org/rfc/rfc9864.html).

## HTTP contracts

Use JSON objects with no additional fields. Reject malformed inputs, duplicate object members and oversized requests. The common failure body contains `code` and `trace_id`. Return 401 for invalid proofs or credentials, 403 for insufficient authority, 409 for lifecycle conflicts, 413 or 422 for invalid input, and 503 for unavailable dependencies. Never echo submitted values in errors.

| Service and route | Authorized input | Success |
|---|---|---|
| Issuer POST /register | Unique agent_id and canonical Ed25519 public_key PEM | Pending identity, thumbprint, version |
| Issuer POST /admin/approve | Admin, agent_id, expected version and thumbprint | Approved |
| Issuer POST /admin/rotate | Admin, agent_id, expected version and new public key | Rotating |
| Issuer PUT /admin/policy | Admin, active version, expected revision, list of exact contexts | Revised policy |
| Issuer POST /auth/challenge | Agent, purpose activate or grant, context for grant only | Envelope |
| Issuer POST /auth/verify | Envelope and signature | Activation or JWT |
| Issuer POST /admin/revoke | Admin, agent_id and optional jti | Durable revocation |
| Issuer POST /status | Dedicated service credential, jti, digest and query nonce | Current decision bound to query |
| Resource POST /challenge | Taskbound authorization header, subject and context | Token-bound envelope |
| Resource POST /execute | Same JWT, envelope, public key and signature | Synthetic result with decision trace |
| Both GET /healthz, /metrics, /audit | Public liveness, protected metrics and event stream | State or bounded read-only event page |

## Threats and assumptions

| Failure | Control | Limit |
|---|---|---|
| Unverified registration | Separate pin approval and private key proof | Human pin verification and recovery remain trusted |
| Stale or duplicate proof | Expiring nonce, purpose and full request binding, serialized consumption | Failed attempts cost a fresh round trip |
| Token loss or confused audience | Pinned verifier, exact claims, matching agent proof and live digest lookup | Joint compromise of a valid key and grant requires revocation |
| Revoked identity, policy drift or status outage | Online decision before each operation, fail closed without a positive response | A decision already in flight can finish across the revocation boundary |
| Duplicate state change | Natural idempotency key for a synthetic acknowledgement, transaction with audit | No distributed transaction with an external system |
| Sensitive logs | Allowlisted fields, safe codes and generated trace IDs | Operators must protect SIEM copies and SQLite files |
| Resource exhaustion | Bounded request size, challenge count and audit pages | External admission control required |

## Acceptance gates

1. Test invalid key type, malformed PEM, duplicate enrollment, unsolicited registration, wrong pin, activation and separate roles. Demonstrate active key rotation and rejection of previous keys, grants and pending proofs.
2. Verify strict signatures, full context, expiry at the boundary, replay and concurrent verification with at most one committed issuance. Show persistence after restart and rollback on audit failure.
3. Independently check the compact Ed25519 JWS. Deny any mismatched mandatory claim, missing telemetry, wrong proof, scope or service. Verify negative cases by inspecting durable effects.
4. Enforce token and identity revocation, policy invalidation and status outage at the resource. Run the full workflow on separate HTTP services with separate storage and keys. Verify sanitized, correlated audit export.
5. Publish 20 labeled cases with measured precision, recall, F1 and p95, five explainable rules and SARIF. Exercise 500 synthetic identities and report population, actual concurrency, latency and resource bounds separately.
6. Verify a clean install, generated contracts, type checks, tests, static analysis, Compose restart, backup and recovery guidance, a sanitized recording, public commit, CI, tag and downloadable release assets.
