"""Local holder and operator clients. Private signing keys never cross HTTP."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.crypto import hash_token, load_private, pem, sign, thumb
from app.models import (
    Context,
    Envelope,
    Execution,
    Grant,
    Identity,
    Intent,
    Outcome,
    Pin,
    Policy,
    Proof,
    Registration,
    Revoke,
    Rotation,
)


def auth(token: str, scheme: str = "Bearer") -> dict[str, str]:
    return {"Authorization": scheme + " " + token}


@dataclass
class Agent:
    issuer: httpx.Client
    resource: httpx.Client
    name: str
    key: Ed25519PrivateKey = field(repr=False)

    @classmethod
    def local(cls, issuer: httpx.Client, resource: httpx.Client, name: str, path: Path) -> "Agent":
        return cls(issuer, resource, name, load_private(path.read_bytes()))

    def pin(self, version: int) -> Pin:
        return Pin(agent_id=self.name, version=version, thumbprint=thumb(self.key.public_key()))

    def register(self) -> Identity:
        body = Registration(agent_id=self.name, public_key=pem(self.key.public_key()))
        result = Identity.model_validate(
            self.issuer.post("/register", json=body.model_dump()).raise_for_status().json()
        )
        if result.agent_id != self.name or result.thumbprint != self.pin(1).thumbprint:
            raise ValueError("registration mismatch")
        return result

    def prove(self, intent: Intent, token: str | None = None) -> Proof:
        executing = intent.purpose == "execute"
        if executing != (token is not None) or intent.agent_id != self.name:
            raise ValueError("intent mismatch")
        if token is None:
            reply = self.issuer.post("/auth/challenge", json=intent.model_dump())
        else:
            reply = self.resource.post(
                "/challenge", json=intent.model_dump(), headers=auth(token, "Taskbound")
            )
        env = Envelope.model_validate(reply.raise_for_status().json())
        binding = None if token is None else hash_token(token)
        if (
            env.intent != intent
            or env.thumbprint != thumb(self.key.public_key())
            or env.binding != binding
        ):
            raise ValueError("unexpected challenge")
        return Proof(challenge=env, signature=sign(self.key, env))

    def authenticate(self, context: Context | None) -> httpx.Response:
        proof = self.prove(
            Intent(
                agent_id=self.name,
                purpose="activate" if context is None else "grant",
                context=context,
            )
        )
        return self.issuer.post("/auth/verify", json=proof.model_dump())

    def activate(self) -> Identity:
        return Identity.model_validate(self.authenticate(None).raise_for_status().json())

    def grant(self, context: Context) -> Grant:
        return Grant.model_validate(self.authenticate(context).raise_for_status().json())

    def invocation(self, token: str, context: Context) -> Execution:
        proof = self.prove(Intent(agent_id=self.name, purpose="execute", context=context), token)
        return Execution(
            challenge=proof.challenge,
            signature=proof.signature,
            public_key=pem(self.key.public_key()),
        )

    def send(self, token: str, proof: Execution) -> httpx.Response:
        return self.resource.post(
            "/execute", headers=auth(token, "Taskbound"), json=proof.model_dump()
        )

    def execute(self, grant: Grant, context: Context) -> Outcome:
        proof = self.invocation(grant.access_token, context)
        return Outcome.model_validate(
            self.send(grant.access_token, proof).raise_for_status().json()
        )


@dataclass
class Operator:
    issuer: httpx.Client
    admin: str = field(repr=False)

    def lookup(self, name: str) -> Identity:
        return Identity.model_validate(
            self.issuer.get("/admin/identity/" + name, headers=auth(self.admin))
            .raise_for_status()
            .json()
        )

    def approve(self, pin: Pin) -> Identity:
        return Identity.model_validate(
            self.issuer.post("/admin/approve", json=pin.model_dump(), headers=auth(self.admin))
            .raise_for_status()
            .json()
        )

    def rotate(self, body: Rotation) -> Identity:
        return Identity.model_validate(
            self.issuer.post("/admin/rotate", json=body.model_dump(), headers=auth(self.admin))
            .raise_for_status()
            .json()
        )

    def assign(self, identity: Identity, contexts: list[Context]) -> Identity:
        body = Policy(
            agent_id=identity.agent_id,
            version=identity.version,
            revision=identity.revision,
            allow=contexts,
        )
        return Identity.model_validate(
            self.issuer.put("/admin/policy", json=body.model_dump(), headers=auth(self.admin))
            .raise_for_status()
            .json()
        )

    def revoke(self, name: str, jti: str | None = None) -> None:
        self.issuer.post(
            "/admin/revoke",
            json=Revoke(agent_id=name, jti=jti).model_dump(),
            headers=auth(self.admin),
        ).raise_for_status()


def audit(client: httpx.Client, reader: str, trace: str | None = None) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    cursor = 0
    while True:
        params: dict[str, str | int] = {"after": cursor, "limit": 500}
        if trace is not None:
            params["trace_id"] = trace
        batch = client.get("/audit", headers=auth(reader), params=params).raise_for_status().json()
        records.extend(batch)
        if len(batch) < 500:
            return records
        cursor = batch[-1]["seq"]
