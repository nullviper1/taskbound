"""Enrollment, proof of possession and revocation authority."""

import json
import sqlite3
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, Request

from app.common import authorize, service, validate_credentials
from app.crypto import hash_token, new_nonce, parse_public, pem, thumb, verify_signature
from app.jose import TTL, issue
from app.models import (
    ISSUER,
    Claims,
    Confirmation,
    Context,
    Envelope,
    Grant,
    Identity,
    Intent,
    Name,
    Pin,
    Policy,
    Proof,
    Query,
    Registration,
    Revoke,
    Revoked,
    Rotation,
    Status,
)
from app.store import Attempt, Clock, Rejected, Store
from engine.policy import CATALOG, Evidence, assigned


def identity(a: Attempt, name: str) -> sqlite3.Row:
    row = a.conn.execute("SELECT * FROM agents WHERE agent_id=?", (name,)).fetchone()
    if row is None:
        raise Rejected("identity_unavailable", 403)
    a.agent = name
    return row


def summary(a: Attempt, name: str) -> Identity:
    row = identity(a, name)
    return Identity(
        agent_id=name,
        version=row["version"],
        state=row["state"],
        thumbprint=row["thumbprint"],
        revision=row["revision"],
    )


def take_pin(a: Attempt, public_key: str, issuer_pin: str) -> tuple[str, str]:
    try:
        key = parse_public(public_key)
    except ValueError as exc:
        raise Rejected("public_key_invalid", 422) from exc
    pin = thumb(key)
    a.require(pin != issuer_pin, "issuer_key_reserved", 409)
    a.require(
        a.conn.execute("SELECT 1 FROM pins WHERE thumbprint=?", (pin,)).fetchone() is None,
        "key_already_enrolled",
        409,
    )
    a.conn.execute("INSERT INTO pins VALUES(?)", (pin,))
    a.reference = pin
    return pem(key), pin


def retire(a: Attempt, name: str) -> None:
    a.conn.execute("UPDATE challenges SET used=1 WHERE agent=?", (name,))
    a.conn.execute("UPDATE grants SET revoked=1 WHERE agent_id=?", (name,))


def create_issuer(
    path: str,
    key: Ed25519PrivateKey,
    admin: str,
    reader: str,
    status_key: str,
    clock: Clock = time.time,
) -> FastAPI:
    validate_credentials(admin, reader, status_key)
    issuer_pin = thumb(key.public_key())
    store = Store(path, "issuer", clock)
    api = service(store, reader)

    @api.post("/register", status_code=201)
    def register(body: Registration) -> Identity:
        with store.operation("registration") as a:
            a.require(
                a.conn.execute("SELECT 1 FROM agents WHERE agent_id=?", (body.agent_id,)).fetchone()
                is None,
                "identity_reserved",
                409,
            )
            encoded, pin = take_pin(a, body.public_key, issuer_pin)
            a.conn.execute(
                "INSERT INTO agents(agent_id,pem,thumbprint,version,revision,state) VALUES(?,?,?,1,0,'pending')",
                (body.agent_id, encoded, pin),
            )
            return summary(a, body.agent_id)

    @api.get("/admin/identity/{agent_id}")
    def lookup(agent_id: Name, request: Request) -> Identity:
        authorize(request, store, admin)
        with store.operation("identity.lookup") as a:
            return summary(a, agent_id)

    @api.post("/admin/approve")
    def approve(body: Pin, request: Request) -> Identity:
        authorize(request, store, admin)
        with store.operation("key.approve") as a:
            current = summary(a, body.agent_id)
            a.require(
                current.state in {"pending", "rotating"}
                and current.version == body.version
                and current.thumbprint == body.thumbprint,
                "approval_conflict",
                409,
            )
            a.reference = current.thumbprint
            a.conn.execute("UPDATE agents SET state='approved' WHERE agent_id=?", (body.agent_id,))
            return summary(a, body.agent_id)

    @api.post("/admin/rotate")
    def rotate(body: Rotation, request: Request) -> Identity:
        authorize(request, store, admin)
        with store.operation("key.rotate") as a:
            row = identity(a, body.agent_id)
            a.require(
                row["state"] == "active" and row["version"] == body.version,
                "rotation_conflict",
                409,
            )
            encoded, pin = take_pin(a, body.public_key, issuer_pin)
            retire(a, body.agent_id)
            a.conn.execute(
                "UPDATE agents SET pem=?,thumbprint=?,version=version+1,state='rotating',policy='[]',revision=revision+1 WHERE agent_id=?",
                (encoded, pin, body.agent_id),
            )
            return summary(a, body.agent_id)

    @api.put("/admin/policy")
    def policy(body: Policy, request: Request) -> Identity:
        authorize(request, store, admin)
        with store.operation("policy.replace") as a:
            row = identity(a, body.agent_id)
            a.require(
                row["state"] == "active"
                and row["version"] == body.version
                and row["revision"] == body.revision,
                "policy_conflict",
                409,
            )
            a.require(
                all(c in CATALOG for c in body.allow) and len(body.allow) == len(set(body.allow)),
                "invalid_assignment",
                422,
            )
            policy = json.dumps([c.model_dump() for c in body.allow], sort_keys=True)
            a.reference = hash_token(policy)
            if row["policy"] != policy:
                retire(a, body.agent_id)
                a.conn.execute(
                    "UPDATE agents SET policy=?,revision=revision+1 WHERE agent_id=?",
                    (policy, body.agent_id),
                )
            return summary(a, body.agent_id)

    @api.post("/auth/challenge")
    def challenge(body: Intent) -> Envelope:
        with store.operation("challenge.issue") as a:
            agent = summary(a, body.agent_id)
            a.require(
                (body.purpose == "activate" and agent.state == "approved")
                or (body.purpose == "grant" and agent.state == "active"),
                "identity_unavailable",
            )
            return a.save(
                Envelope(
                    intent=body,
                    nonce=new_nonce(),
                    version=agent.version,
                    revision=agent.revision,
                    thumbprint=agent.thumbprint,
                    trace_id=a.trace_id,
                    expires_at=a.now + 60,
                    binding=None,
                )
            )

    @api.post("/auth/verify")
    def verify(body: Proof) -> Grant | Identity:
        env = body.challenge
        intent = env.intent
        checks = Evidence()
        with store.operation("proof.verify", evidence=checks) as a:
            a.consume(env)
            row = identity(a, intent.agent_id)
            expected = "approved" if intent.purpose == "activate" else "active"
            checks.identity = (
                row["state"] == expected
                and row["version"] == env.version
                and row["thumbprint"] == env.thumbprint
                and row["revision"] == env.revision
            )
            a.require(checks.identity, "identity_unavailable")
            checks.holder = verify_signature(parse_public(row["pem"]), env, body.signature)
            a.require(checks.holder, "signature_invalid", 401)
            checks.live = True
            if intent.purpose == "activate":
                checks.context = True
                a.event = "key.activate"
                a.reference = env.thumbprint
                a.conn.execute(
                    "UPDATE agents SET state='active' WHERE agent_id=?", (intent.agent_id,)
                )
                return summary(a, intent.agent_id)
            context = intent.context
            if context is None or intent.purpose != "grant":
                raise Rejected("context_required")
            allowed = [Context.model_validate(x) for x in json.loads(row["policy"])]
            checks.context = assigned(context, allowed)
            a.require(checks.permits(), "policy_denied")
            a.event = "grant.issue"
            claims = Claims(
                iss=ISSUER,
                sub=intent.agent_id,
                client_id=intent.agent_id,
                aud=context.audience,
                jti=new_nonce(),
                iat=a.now,
                nbf=a.now,
                exp=a.now + TTL,
                task=context.task,
                resource=context.resource,
                action=context.action,
                scope=context.scope,
                ver=env.version,
                rev=env.revision,
                trace_id=a.trace_id,
                cnf=Confirmation(jkt=env.thumbprint),
            )
            token = issue(key, claims)
            a.reference = hash_token(claims.jti)
            a.conn.execute(
                "INSERT INTO grants(jti,agent_id,digest,version,revision,expires,trace) VALUES(?,?,?,?,?,?,?)",
                (
                    claims.jti,
                    claims.sub,
                    hash_token(token),
                    claims.ver,
                    claims.rev,
                    claims.exp,
                    a.trace_id,
                ),
            )
            return Grant(
                access_token=token, jti=claims.jti, expires_at=claims.exp, trace_id=a.trace_id
            )

    @api.post("/admin/revoke")
    def revoke(body: Revoke, request: Request) -> Revoked:
        authorize(request, store, admin)
        with store.operation("identity.revoke" if body.jti is None else "grant.revoke") as a:
            identity(a, body.agent_id)
            if body.jti is None:
                retire(a, body.agent_id)
                a.conn.execute(
                    "UPDATE agents SET state='revoked',policy='[]' WHERE agent_id=?",
                    (body.agent_id,),
                )
            else:
                grant = a.conn.execute(
                    "SELECT trace FROM grants WHERE jti=? AND agent_id=?", (body.jti, body.agent_id)
                ).fetchone()
                if grant is None:
                    raise Rejected("grant_unknown", 409)
                a.trace_id = grant["trace"]
                a.reference = hash_token(body.jti)
                a.conn.execute("UPDATE grants SET revoked=1 WHERE jti=?", (body.jti,))
            return Revoked(revoked=True)

    @api.post("/status")
    def status(body: Query, request: Request) -> Status:
        authorize(request, store, status_key)
        try:
            with store.operation("grant.status") as a:
                grant = a.conn.execute(
                    "SELECT * FROM grants WHERE jti=? AND digest=?", (body.jti, body.digest)
                ).fetchone()
                if grant is None:
                    raise Rejected("grant_unknown")
                a.trace_id = grant["trace"]
                a.reference = hash_token(body.jti)
                agent = identity(a, grant["agent_id"])
                a.require(grant["expires"] > a.now, "grant_expired")
                a.require(
                    not grant["revoked"]
                    and agent["state"] == "active"
                    and grant["version"] == agent["version"]
                    and grant["revision"] == agent["revision"],
                    "grant_retired",
                )
        except Rejected:
            return Status(request_id=body.request_id, active=False)
        return Status(request_id=body.request_id, active=True)

    return api
