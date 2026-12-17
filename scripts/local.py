"""Loopback integration environment using two fresh OS processes and real HTTP."""

import multiprocessing as mp
import os
import socket
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

import httpx
import uvicorn


def worker(port_file: Path, name: str, root: Path, issuer: str):
    os.environ.update(
        TB_DB=str(root / (name + ".db")),
        TB_VAULT=str(root / "keys" / name),
        TB_ISSUER_URL=issuer,
        TB_JSON_LOG="0",
    )
    config = uvicorn.Config(
        "app.server:" + name,
        factory=True,
        access_log=False,
        log_level="error",
        timeout_graceful_shutdown=3,
        proxy_headers=False,
    )
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(128)
        pending = port_file.with_suffix(".tmp")
        pending.write_text(str(listener.getsockname()[1]), encoding="ascii")
        pending.replace(port_file)
        uvicorn.Server(config).run(sockets=[listener])


def ready(client: httpx.Client, service):
    for _ in range(300):
        try:
            info = client.get("/healthz", timeout=1)
            if info.status_code == 200 and info.json().get("service") == service:
                return
        except httpx.TransportError:
            pass
        time.sleep(0.1)
    raise RuntimeError(service + " did not start")


@contextmanager
def launch(root: Path, name: str, issuer=""):
    from uuid import uuid4

    port_file = root / (str(uuid4()) + ".port")
    child = mp.get_context("spawn").Process(target=worker, args=(port_file, name, root, issuer))
    child.start()
    try:
        for _ in range(600):
            if port_file.is_file():
                break
            if not child.is_alive():
                raise RuntimeError(name + " exited during startup")
            time.sleep(0.1)
        else:
            raise RuntimeError(name + " startup timeout")
        url = "http://127.0.0.1:" + str(int(port_file.read_text(encoding="ascii")))
        with httpx.Client(base_url=url, trust_env=False, timeout=20) as client:
            ready(client, name)
            yield client
    finally:
        if child.is_alive():
            child.terminate()
        child.join(8)
        if child.is_alive():
            child.kill()
            child.join(5)
        child.close()


@contextmanager
def pair(root: Path):
    with ExitStack() as stack:
        issuer = stack.enter_context(launch(root, "issuer"))
        resource = stack.enter_context(launch(root, "resource", str(issuer.base_url)))
        yield issuer, resource


@contextmanager
def containers():
    with (
        httpx.Client(base_url="http://issuer:8000", trust_env=False, timeout=15) as issuer,
        httpx.Client(base_url="http://resource:8000", trust_env=False, timeout=15) as resource,
    ):
        ready(issuer, "issuer")
        ready(resource, "resource")
        yield issuer, resource
