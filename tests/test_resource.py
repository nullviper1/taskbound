import json
import shutil
import subprocess
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from agent.client import audit, auth
from app.crypto import new_nonce, pem
from app.jose import authenticate, issue
from app.models import Intent
from app.resource import create_resource
from engine.policy import CATALOG, Evidence
from engine.reports import sarif
from scripts.evaluate import evaluate


def test_independent_node_jws(lab):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node required for independent JWS verification in release CI")
    a = lab.enrolled([CATALOG[0]])
    grant = a.grant(CATALOG[0])
    data = {
        "token": grant.access_token,
        "issuer": pem(lab.signing_key.public_key()),
        "holder": pem(a.key.public_key()),
        "now": lab.now[0],
    }
    run = subprocess.run(
        [node, str(Path(__file__).with_name("verify.mjs"))],
        input=json.dumps(data),
        text=True,
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert run.returncode == 0 and run.stdout.strip() == "verified"


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("iss", "urn:other"),
        ("sub", "wrong-agent"),
        ("client_id", "other"),
        ("aud", "urn:taskbound:other"),
        ("scope", "shipment-17:read"),
        ("resource", "invoice-42"),
        ("task", "case-note"),
        ("action", "read"),
        ("jti", "malformed"),
        ("ver", 0),
        ("iat", True),
        ("nbf", 1),
        ("exp", 1),
        ("cnf", {}),
        ("rev", -1),
        ("exp", "longer"),
        ("nbf", "future"),
        ("signature", None),
        ("unknown", None),
        ("extra", None),
    ],
)
def test_strict_claim_checks(lab, key, value):
    op = CATALOG[2]
    a = lab.enrolled([op])
    grant = a.grant(op)
    trusted = lab.signing_key
    claims = authenticate(trusted.public_key(), grant.access_token)
    if key == "signature":
        token = issue(Ed25519PrivateKey.generate(), claims)
    elif key == "unknown":
        token = "invalid"
    else:
        if value == "longer":
            value = claims.exp + 1
        elif value == "future":
            value = claims.iat + 1
        if key in {"extra", "cnf"}:
            from joserfc import jwt
            from joserfc.jwk import OKPKey

            from app.jose import header

            token = jwt.encode(
                header(trusted.public_key()),
                {**claims.model_dump(), key: value},
                OKPKey.import_key(trusted),
                algorithms=["Ed25519"],
            )
        else:
            token = issue(trusted, claims.model_copy(update={key: value}))
    response = lab.resource.post(
        "/challenge",
        headers=auth(token, "Taskbound"),
        json=Intent(agent_id=a.name, purpose="execute", context=op).model_dump(),
    )
    assert response.status_code in {401, 403}
    assert lab.resource.app.state.store.metrics()["effects"] == 0


@pytest.mark.parametrize("field", ["jti", "ver", "rev", "trace_id"])
def test_exact_issued_digest_required(lab, field):
    op = CATALOG[2]
    a = lab.enrolled([op])
    g = a.grant(op)
    claims = authenticate(lab.signing_key.public_key(), g.access_token)
    value = new_nonce() if field in ("jti", "trace_id") else 4
    other = issue(lab.signing_key, claims.model_copy(update={field: value}))
    reply = a.send(other, a.invocation(other, op))
    assert reply.status_code == 403 and reply.json()["code"] == "grant_inactive"
    assert lab.resource.app.state.store.metrics()["effects"] == 0


@pytest.mark.parametrize(
    "case", ["timeout", "offline", "stale", "bad-json", "false", "delay", "duplicate"]
)
def test_status_fail_closed(lab, case):
    def answer(request):
        message = json.loads(request.content)
        assert set(message) == {"jti", "digest", "request_id"}
        assert request.headers["authorization"] == "Bearer " + lab.status
        if case == "timeout":
            raise httpx.ReadTimeout("offline")
        if case == "offline":
            return httpx.Response(503)
        if case == "bad-json":
            return httpx.Response(200, json={"active": "true"})
        if case == "duplicate":
            return httpx.Response(200, content=b'{"active":true,"active":false}')
        if case == "delay":
            lab.now[0] += 60
        return httpx.Response(
            200,
            json={
                "active": case != "false",
                "request_id": new_nonce() if case == "stale" else message["request_id"],
            },
        )

    fake = httpx.Client(transport=httpx.MockTransport(answer), base_url="http://issuer")
    resource = create_resource(
        ":memory:", lab.signing_key.public_key(), lab.reader, lab.status, fake, lambda: lab.now[0]
    )
    with TestClient(resource) as client:
        a = lab.enrolled([CATALOG[2]])
        a.resource = client
        grant = a.grant(CATALOG[2])
        p = a.invocation(grant.access_token, CATALOG[2])
        response = a.send(grant.access_token, p)
        assert response.status_code == {"false": 403, "delay": 401}.get(case, 503)
        assert resource.state.store.metrics()["effects"] == 0
        assert a.send(grant.access_token, p).status_code == 401


def test_cross_grant_binding_and_withdrawal(lab):
    op = CATALOG[2]
    a = lab.enrolled([op])
    g1, g2 = a.grant(op), a.grant(op)
    binding = a.invocation(g1.access_token, op)
    assert a.send(g2.access_token, binding).status_code == 403
    lab.operator.revoke(a.name, g1.jti)
    assert a.send(g1.access_token, binding).status_code == 403
    assert lab.resource.app.state.store.metrics()["effects"] == 0
    assert a.execute(g2, op).applied
    assert not a.execute(g2, op).applied
    records = audit(lab.resource, lab.reader, g1.trace_id)
    assert records[-1]["code"] == "grant_inactive"


def test_no_observation_is_not_safe():
    assert Evidence().explain()["risk"] == 100
    for gate in ("identity", "holder", "fresh", "context", "live"):
        e = Evidence(True, True, True, True, True)
        assert e.permits() and e.explain()["risk"] == 0
        setattr(e, gate, None)
        assert not e.permits() and e.explain()["risk"] > 0
        setattr(e, gate, False)
        assert not e.permits() and e.explain()["risk"] > 0


def test_benchmark():
    metrics, results = evaluate()
    assert (
        metrics["cases"] == 20 and metrics["f1"] == metrics["precision"] == metrics["recall"] == 1
    )
    assert metrics["tp"] == 14 and metrics["tn"] == 6 and metrics["p95_ms"] > 0
    assert not metrics["unexpected_codes_or_effects"]
    findings = sarif(results)["runs"][0]["results"]
    assert {f["ruleId"] for f in findings} == {"R1", "R2", "R3", "R4", "R5"}
    assert len(findings) == 14
