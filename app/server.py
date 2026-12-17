"""Environment-driven factories. Each process gets a distinct credential directory."""

import logging
import os
from pathlib import Path

import httpx
from fastapi import FastAPI

from app.crypto import load_private, parse_public


def base_url(value: str, docker: bool = False) -> str:
    url = httpx.URL(value)
    if url.path != "/" or url.query or url.fragment or url.userinfo or not url.host:
        raise ValueError("absolute service origin required")
    if url.scheme == "https" or (url.scheme == "http" and url.host == "127.0.0.1"):
        return value
    if docker and value in {"http://issuer:8000", "http://resource:8000"}:
        return value
    raise ValueError("use TLS outside loopback or the internal demo network")


def prepare() -> tuple[Path, str]:
    vault = Path(os.environ["TB_VAULT"])
    path = os.environ["TB_DB"]
    if os.environ.get("TB_JSON_LOG", "1") == "1":
        logger = logging.getLogger("taskbound.events")
        if not logger.handlers:
            logger.addHandler(logging.StreamHandler())
        logger.propagate = False
        logger.setLevel(logging.INFO)
    return vault, path


def secret(vault: Path, role: str) -> str:
    return (vault / (role + ".key")).read_text(encoding="ascii").strip()


def issuer() -> FastAPI:
    from app.issuer import create_issuer

    vault, path = prepare()
    return create_issuer(
        path,
        load_private((vault / "issuer.pem").read_bytes()),
        secret(vault, "admin"),
        secret(vault, "reader"),
        secret(vault, "status"),
    )


def resource() -> FastAPI:
    from app.resource import create_resource

    vault, path = prepare()
    origin = base_url(os.environ["TB_ISSUER_URL"], os.environ.get("TB_DEMO_NETWORK") == "1")
    public = parse_public((vault / "issuer.pub").read_text(encoding="ascii"))
    return create_resource(
        path,
        public,
        secret(vault, "reader"),
        secret(vault, "status"),
        httpx.Client(base_url=origin, trust_env=False, timeout=2.0),
    )
