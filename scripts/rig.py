"""Disposable in-process test transport. No private keys or credentials on disk."""

import time
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from pathlib import Path

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from agent.client import Agent, Operator
from app.crypto import new_nonce
from app.issuer import create_issuer
from app.resource import create_resource


@dataclass
class Rig:
    issuer: TestClient
    resource: TestClient
    operator: Operator
    signing_key: Ed25519PrivateKey = field(repr=False)
    reader: str = field(repr=False)
    status: str = field(repr=False)
    now: list[int]

    def agent(self, name="worker-01"):
        return Agent(self.issuer, self.resource, name, Ed25519PrivateKey.generate())

    def enrolled(self, contexts, name="worker-01"):
        agent = self.agent(name)
        agent.register()
        self.operator.approve(agent.pin(1))
        self.operator.assign(agent.activate(), contexts)
        return agent


@contextmanager
def rig(directory: Path | None = None, offline=False) -> Iterator[Rig]:
    signing_key = Ed25519PrivateKey.generate()
    admin, reader, status = new_nonce(), new_nonce(), new_nonce()
    now = [int(time.time())]

    def clock():
        return now[0]

    def db(name):
        return str(directory / (name + ".db")) if directory else ":memory:"

    with ExitStack() as stack:
        issuer = stack.enter_context(
            TestClient(create_issuer(db("issuer"), signing_key, admin, reader, status, clock))
        )
        client = (
            httpx.Client(
                transport=httpx.MockTransport(lambda _: httpx.Response(503)),
                base_url="http://issuer",
            )
            if offline
            else issuer
        )
        resource = stack.enter_context(
            TestClient(
                create_resource(
                    db("resource"), signing_key.public_key(), reader, status, client, clock
                )
            )
        )
        yield Rig(issuer, resource, Operator(issuer, admin), signing_key, reader, status, now)
