import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from agent.client import audit, auth
from app.crypto import new_nonce, pem, sign
from app.models import Intent, Rotation
from engine.policy import CATALOG


def test_registration_requires_approval(lab):
    a = lab.agent()
    pending = a.register()
    assert pending.state == "pending"
    with pytest.raises(httpx.HTTPStatusError) as error:
        a.register()
    assert error.value.response.status_code == 409
    body = Intent(agent_id=a.name, purpose="activate")
    assert lab.issuer.post("/auth/challenge", json=body.model_dump()).status_code == 403
    pin = a.pin(1).model_dump()
    for field, bad in [("thumbprint", new_nonce()), ("version", 2)]:
        assert (
            lab.issuer.post(
                "/admin/approve", headers=auth(lab.operator.admin), json={**pin, field: bad}
            ).status_code
            == 409
        )
    assert lab.operator.approve(a.pin(1)).state == "approved"
    grant = Intent(agent_id=a.name, purpose="grant", context=CATALOG[0])
    assert lab.issuer.post("/auth/challenge", json=grant.model_dump()).status_code == 403
    proof = a.prove(body)
    wrong = proof.model_copy(
        update={"signature": sign(Ed25519PrivateKey.generate(), proof.challenge)}
    )
    assert lab.issuer.post("/auth/verify", json=wrong.model_dump()).status_code == 401
    assert lab.operator.lookup(a.name).state == "approved"
    assert a.activate().state == "active"
    assert a.authenticate(CATALOG[0]).status_code == 403


def test_reject_silent_key_reuse_and_wrong_type(lab):
    a = lab.agent()
    a.register()
    wrong = (
        x25519.X25519PrivateKey.generate()
        .public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    good = pem(a.key.public_key())
    for key in ["broken", wrong, good + good, " " + good, good.rstrip(), good + "junk"]:
        assert (
            lab.issuer.post(
                "/register", json={"agent_id": "another", "public_key": key}
            ).status_code
            == 422
        )
    for key in [good, pem(lab.signing_key.public_key())]:
        assert (
            lab.issuer.post(
                "/register", json={"agent_id": "another", "public_key": key}
            ).status_code
            == 409
        )


def test_rotation(lab):
    op = CATALOG[2]
    a = lab.enrolled([op])
    grant = a.grant(op)
    pending = a.prove(Intent(agent_id=a.name, purpose="grant", context=op))
    a2 = replace(a, key=Ed25519PrivateKey.generate())
    rotation = Rotation(agent_id=a.name, version=1, public_key=pem(a2.key.public_key()))
    state = lab.operator.rotate(rotation)
    assert state.state == "rotating" and state.version == 2
    assert lab.issuer.post("/auth/verify", json=pending.model_dump()).status_code == 401
    assert a.send(grant.access_token, a.invocation(grant.access_token, op)).status_code == 403
    lab.operator.approve(a2.pin(2))
    assert a2.activate().state == "active"
    assert a2.authenticate(op).status_code == 403
    with pytest.raises(ValueError, match="unexpected challenge"):
        a.authenticate(op)
    lab.operator.assign(lab.operator.lookup(a.name), [op])
    assert a2.execute(a2.grant(op), op).applied
    roll_back = rotation.model_copy(update={"version": 2, "public_key": pem(a.key.public_key())})
    assert (
        lab.issuer.post(
            "/admin/rotate", json=roll_back.model_dump(), headers=auth(lab.operator.admin)
        ).status_code
        == 409
    )
    lab.operator.revoke(a.name)
    assert (
        lab.issuer.post(
            "/admin/rotate", json=roll_back.model_dump(), headers=auth(lab.operator.admin)
        ).status_code
        == 409
    )


@pytest.mark.parametrize("path", ["approve", "rotate", "revoke", "policy"])
def test_role_boundaries(lab, path):
    a = lab.enrolled([CATALOG[0]])
    body = {"agent_id": a.name, "version": 1}
    docs = {
        "approve": a.pin(1).model_dump(),
        "rotate": {**body, "public_key": pem(Ed25519PrivateKey.generate().public_key())},
        "revoke": {"agent_id": a.name},
        "policy": {**body, "revision": 1, "allow": []},
    }
    for credential in [lab.reader, lab.status]:
        reply = lab.issuer.request(
            "PUT" if path == "policy" else "POST",
            "/admin/" + path,
            json=docs[path],
            headers=auth(credential),
        )
        assert reply.status_code == 403
    assert lab.issuer.get("/audit", headers=auth(lab.status)).status_code == 403
    assert lab.resource.get("/metrics").status_code == 401
    assert (
        lab.issuer.post(
            "/status",
            headers=auth(lab.reader),
            json={"jti": new_nonce(), "digest": "f" * 64, "request_id": new_nonce()},
        ).status_code
        == 403
    )
    assert lab.operator.lookup(a.name).state == "active"


@pytest.mark.parametrize(
    "kind",
    [
        "invalid",
        "empty",
        "changed-task",
        "changed-version",
        "expired",
        "reused",
        "changed-agent",
        "no-padding",
        "bad-key",
    ],
)
def test_bound_challenge(lab, kind):
    a = lab.enrolled([CATALOG[0]])
    proof = a.prove(Intent(agent_id=a.name, purpose="grant", context=CATALOG[0]))
    data = proof.model_dump()
    if kind == "invalid":
        data["signature"] = "_" * 88
    if kind == "empty":
        data["signature"] = ""
    if kind == "changed-task":
        data["challenge"]["intent"]["context"]["task"] = "other"
    if kind == "changed-version":
        data["challenge"]["version"] = 2
    if kind == "changed-agent":
        data["challenge"]["intent"]["agent_id"] = "other"
    if kind == "expired":
        lab.now[0] += 60
    if kind == "reused":
        lab.issuer.post("/auth/verify", json=data).raise_for_status()
    if kind == "bad-key":
        data["signature"] = sign(Ed25519PrivateKey.generate(), proof.challenge)
    if kind == "no-padding":
        data["signature"] = data["signature"].rstrip("=")
    result = lab.issuer.post("/auth/verify", json=data)
    assert result.status_code == 401 and set(result.json()) == {"code", "trace_id"}
    if kind in ("invalid", "empty", "bad-key", "no-padding"):
        assert lab.issuer.post("/auth/verify", json=proof.model_dump()).status_code == 401
    assert lab.issuer.app.state.store.metrics()["current_grants"] == int(kind == "reused")


def test_serialized_issuance_and_execution(lab):
    c = CATALOG[2]
    a = lab.enrolled([c])
    p = a.prove(Intent(agent_id=a.name, purpose="grant", context=c))
    with ThreadPoolExecutor(8) as pool:
        replies = list(
            pool.map(lambda _: lab.issuer.post("/auth/verify", json=p.model_dump()), range(8))
        )
        assert sorted(r.status_code for r in replies) == [200] + [401] * 7
        token = next(r.json()["access_token"] for r in replies if r.status_code == 200)
        proof = a.invocation(token, c)
        statuses = list(pool.map(lambda _: a.send(token, proof).status_code, range(8)))
        assert sorted(statuses) == [200] + [401] * 7
    assert lab.resource.app.state.store.metrics()["effects"] == 1
    assert lab.issuer.app.state.store.metrics()["current_grants"] == 1


def test_redaction_and_safe_errors(lab, caplog):
    caplog.set_level("INFO", logger="taskbound.events")
    a = lab.enrolled([CATALOG[2]])
    grant = a.grant(CATALOG[2])
    proof = a.invocation(grant.access_token, CATALOG[2])
    a.send(grant.access_token, proof).raise_for_status()
    marker = new_nonce()
    for client in (lab.issuer, lab.resource):
        for payload, code in [
            (b"{}", 422),
            (b'{"agent_id":"x","agent_id":"y"}', 422),
            (b"[" * 1200, 422),
            (b"q" * 16385, 413),
            (json.dumps({"bad": marker}).encode(), 422),
        ]:
            response = client.post(
                "/register" if client == lab.issuer else "/execute",
                content=payload,
                headers={"Content-Type": "application/json"},
            )
            assert response.status_code == code and marker not in response.text
            assert response.headers["cache-control"] == "no-store"
            assert set(response.json()) == {"code", "trace_id"}
    records = audit(lab.issuer, lab.reader) + audit(lab.resource, lab.reader)
    assert len(records) == len({x["event_id"] for x in records})
    assert all(x["timestamp"].endswith("Z") for x in records)
    combined = json.dumps(records) + caplog.text
    for value in [
        grant.access_token,
        grant.jti,
        proof.signature,
        proof.challenge.nonce,
        lab.reader,
        lab.operator.admin,
        lab.status,
        marker,
        "PRIVATE KEY",
    ]:
        assert value not in combined


def test_nonce_budget_and_policy_epoch(lab):
    a = lab.enrolled([CATALOG[0]])
    body = Intent(agent_id=a.name, purpose="grant", context=CATALOG[0])
    for _ in range(32):
        old = a.prove(body)
    assert lab.issuer.post("/auth/challenge", json=body.model_dump()).status_code == 429
    state = lab.operator.lookup(a.name)
    lab.operator.assign(state, [CATALOG[1]])
    assert lab.issuer.post("/auth/verify", json=old.model_dump()).status_code == 401
    assert a.grant(CATALOG[1]).expires_at == lab.now[0] + 300
    assert (
        lab.issuer.put(
            "/admin/policy",
            headers=auth(lab.operator.admin),
            json={"agent_id": a.name, "version": 1, "revision": state.revision, "allow": []},
        ).status_code
        == 409
    )
