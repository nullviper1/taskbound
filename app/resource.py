"""Independent receiver. The only private credential is for online status."""

import time
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI, Request

from app.common import credential, service, validate_credentials
from app.crypto import hash_token, new_nonce, parse_public, strict_json, thumb, verify_signature
from app.jose import TTL, authenticate
from app.models import AUDIENCE, ISSUER, Claims, Envelope, Execution, Intent, Outcome, Query, Status
from app.store import Attempt, Clock, Rejected, Store
from engine.policy import CATALOG, Evidence


def validate(
    a: Attempt, checks: Evidence, key: Ed25519PublicKey, token: str, intent: Intent
) -> Claims:
    try:
        c = authenticate(key, token)
    except ValueError as exc:
        checks.identity = False
        raise Rejected("grant_invalid", 401) from exc
    a.trace_id = c.trace_id
    a.agent = c.sub
    a.reference = hash_token(c.jti)
    checks.identity = c.iss == ISSUER and c.client_id == c.sub == intent.agent_id
    a.require(checks.identity, "identity_mismatch")
    checks.fresh = c.iat == c.nbf and c.exp - c.iat == TTL and c.nbf <= a.now < c.exp
    a.require(checks.fresh, "grant_expired" if c.exp <= a.now else "grant_time_invalid", 401)
    op = intent.context
    checks.context = bool(
        intent.purpose == "execute"
        and op
        and op in CATALOG
        and c.aud == AUDIENCE
        and c.context() == op
        and c.scope == op.scope
    )
    a.require(checks.context, "operation_mismatch")
    return c


def perform(a: Attempt, claims: Claims) -> Outcome:
    """Closed operation dispatch. No caller-supplied SQL, tool or network target."""
    op = claims.context()
    receipt = new_nonce()
    applied = False
    result: dict[str, Any]
    if op == CATALOG[0]:
        row = a.conn.execute("SELECT id,cents FROM invoices WHERE id=?", (op.resource,)).fetchone()
        if row is None:
            raise Rejected("record_unavailable", 503)
        result = {"invoice": row["id"], "cents": row["cents"], "currency": "USD"}
    elif op == CATALOG[1]:
        result = {
            "content": [{"type": "text", "text": "Synthetic case 21 has two open items."}],
            "isError": False,
        }
    elif op == CATALOG[2]:
        cur = a.conn.execute(
            "INSERT INTO effects(agent,resource,receipt) VALUES(?,?,?) ON CONFLICT(agent,resource) DO NOTHING",
            (claims.sub, op.resource, receipt),
        )
        applied = cur.rowcount == 1
        receipt = a.conn.execute(
            "SELECT receipt FROM effects WHERE agent=? AND resource=?", (claims.sub, op.resource)
        ).fetchone()[0]
        result = {"shipment": op.resource, "acknowledged": True}
    else:
        raise Rejected("unknown_operation")
    a.reference = receipt
    return Outcome(trace_id=claims.trace_id, receipt=receipt, applied=applied, result=result)


def check_status(client: httpx.Client, status_key: str, c: Claims, token: str) -> bool:
    query = Query(jti=c.jti, digest=hash_token(token), request_id=new_nonce())
    with client.stream(
        "POST",
        "/status",
        json=query.model_dump(),
        follow_redirects=False,
        headers={"Authorization": "Bearer " + status_key, "Accept-Encoding": "identity"},
        timeout=2.0,
    ) as response:
        if response.status_code != 200:
            raise ValueError("status unavailable")
        data = bytearray()
        for piece in response.iter_bytes():
            data.extend(piece)
            if len(data) > 1024:
                raise ValueError("unexpected status size")
        status = Status.model_validate(strict_json(bytes(data)))
        if status.request_id != query.request_id:
            raise ValueError("status mismatch")
        return status.active


def create_resource(
    path: str,
    key: Ed25519PublicKey,
    reader: str,
    status_key: str,
    client: httpx.Client,
    clock: Clock = time.time,
) -> FastAPI:
    validate_credentials(reader, status_key)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("issuer public key required")
    store = Store(path, "resource", clock)
    api = service(store, reader, client.close)

    @api.post("/challenge")
    def challenge(body: Intent, request: Request) -> Envelope:
        token = credential(request, "Taskbound")
        checks = Evidence()
        with store.operation("resource.challenge", evidence=checks) as a:
            c = validate(a, checks, key, token, body)
            value = a.save(
                Envelope(
                    intent=body,
                    nonce=new_nonce(),
                    thumbprint=c.cnf.jkt,
                    version=c.ver,
                    revision=c.rev,
                    trace_id=c.trace_id,
                    expires_at=min(a.now + 60, c.exp),
                    binding=hash_token(token),
                )
            )
            a.evidence = None
            return value

    @api.post("/execute")
    def execute(body: Execution, request: Request) -> Outcome:
        token = credential(request, "Taskbound")
        env = body.challenge
        checks = Evidence()
        with store.operation("resource.proof", evidence=checks) as a:
            c = validate(a, checks, key, token, env.intent)
            a.require(
                env.binding == hash_token(token)
                and env.thumbprint == c.cnf.jkt
                and env.version == c.ver
                and env.revision == c.rev
                and env.trace_id == c.trace_id,
                "binding_mismatch",
            )
            a.consume(env)
            try:
                holder = parse_public(body.public_key)
            except ValueError as exc:
                checks.holder = False
                raise Rejected("proof_key_invalid", 401) from exc
            checks.holder = thumb(holder) == c.cnf.jkt and verify_signature(
                holder, env, body.signature
            )
            a.require(checks.holder, "holder_invalid", 401)
            a.evidence = None

        # Do not hold a SQLite lock across network I/O. A failed lookup burns the proof.
        try:
            checks.live = check_status(client, status_key, c, token)
        except (httpx.HTTPError, ValueError, RecursionError, OverflowError):
            checks.live = None
        with store.operation(
            "resource.execute", trace=c.trace_id, agent=c.sub, evidence=checks
        ) as a:
            a.reference = hash_token(c.jti)
            checks.fresh = c.nbf <= a.now < min(c.exp, env.expires_at)
            a.require(checks.fresh, "grant_expired" if c.exp <= a.now else "challenge_expired", 401)
            a.require(checks.live is not None, "status_unavailable", 503)
            a.require(checks.permits(), "grant_inactive")
            return perform(a, c)

    return api
