"""Shared HTTP safety boundary. Never serialize request contents in errors."""

import re
import secrets
import sqlite3
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Annotated, Any

from fastapi import FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.crypto import new_nonce, strict_json
from app.models import Failure, Opaque
from app.store import Rejected, Store


def validate_credentials(*values: str) -> None:
    if len(set(values)) != len(values) or not all(
        re.fullmatch(r"[a-zA-Z0-9_-]{43}", v) for v in values
    ):
        raise ValueError("distinct 256-bit role credentials required")


def credential(req: Request, scheme: str) -> str:
    values = req.headers.getlist("authorization")
    if len(values) != 1 or not values[0].startswith(scheme + " "):
        return ""
    return values[0][len(scheme) + 1 :]


def authorize(req: Request, store: Store, *keys: str) -> None:
    supplied = credential(req, "Bearer").encode()
    if not any(secrets.compare_digest(supplied, key.encode()) for key in keys):
        with store.operation("unauthorized") as a:
            a.require(False, "role_required", 403 if supplied else 401)


def failure(status: int, code: str, trace: str) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        content={"code": code, "trace_id": trace},
        headers={"Cache-Control": "no-store"},
    )


def denied(store: Store, status: int, code: str) -> JSONResponse:
    try:
        with store.operation("request.rejected"):
            raise Rejected(code, status)
    except Rejected as exc:
        return failure(exc.status, exc.code, exc.trace_id)
    except sqlite3.Error:
        return failure(503, "storage_unavailable", new_nonce())
    raise RuntimeError("unexpected suppression")


class TaskboundAPI(FastAPI):
    def openapi(self) -> dict[str, Any]:
        spec = super().openapi()
        schemes = spec["components"].setdefault("securitySchemes", {})
        for path, operations in spec["paths"].items():
            if path in {"/audit", "/metrics"}:
                role = "AuditReader"
            elif path == "/status":
                role = "StatusClient"
            elif path.startswith("/admin/"):
                role = "Administrator"
            elif path in {"/challenge", "/execute"}:
                role = "TaskGrant"
            else:
                continue
            if role == "TaskGrant":
                schemes[role] = {
                    "type": "apiKey",
                    "in": "header",
                    "name": "Authorization",
                    "description": "Taskbound followed by a space and the compact Ed25519 JWT",
                }
            else:
                schemes[role] = {
                    "type": "http",
                    "scheme": "bearer",
                    "description": role + " credential",
                }
            for operation in operations.values():
                operation["security"] = [{role: []}]
        return spec


def service(store: Store, reader: str, cleanup: Callable[[], None] | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            store.close()
            if cleanup:
                cleanup()

    errors: dict[int | str, dict[str, Any]] = {
        n: {"model": Failure} for n in (401, 403, 409, 413, 422, 429, 503)
    }
    api = TaskboundAPI(
        title="Taskbound " + store.source,
        version="1.0.0",
        lifespan=lifespan,
        responses=errors,
        docs_url=None,
        redoc_url=None,
    )
    api.state.store = store

    @api.exception_handler(Rejected)
    async def rejected(_: Request, exc: Rejected) -> JSONResponse:
        return failure(exc.status, exc.code, exc.trace_id)

    @api.exception_handler(RequestValidationError)
    async def invalid(_: Request, exc: RequestValidationError) -> JSONResponse:
        return await run_in_threadpool(denied, store, 422, "invalid_input")

    @api.exception_handler(HTTPException)
    async def invalid_route(_: Request, exc: HTTPException) -> JSONResponse:
        return await run_in_threadpool(denied, store, exc.status_code, "unsupported_request")

    @api.exception_handler(sqlite3.Error)
    async def storage(_: Request, exc: sqlite3.Error) -> JSONResponse:
        return failure(503, "storage_unavailable", new_nonce())

    api.add_middleware(BodyLimit, store=store)

    @api.get("/healthz")
    def health() -> dict[str, str]:
        return {"service": store.source, "status": "up"}

    @api.get("/metrics")
    def metrics(request: Request) -> dict[str, int]:
        authorize(request, store, reader)
        return store.metrics()

    @api.get("/audit")
    def audit(
        request: Request,
        after: Annotated[int, Query(ge=0, le=2**62)] = 0,
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
        trace_id: Opaque | None = None,
    ) -> list[dict[str, Any]]:
        authorize(request, store, reader)
        return store.events(after, limit, trace_id)

    return api


class BodyLimit:
    def __init__(self, app: ASGIApp, store: Store) -> None:
        self.app = app
        self.store = store

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def secure(message: Message) -> None:
            if message["type"] == "http.response.start":
                message["headers"] = [
                    (k, v) for k, v in message.get("headers", []) if k.lower() != b"cache-control"
                ]
                message["headers"] += [
                    (b"cache-control", b"no-store"),
                    (b"x-content-type-options", b"nosniff"),
                ]
            await send(message)

        if scope["method"] not in {"POST", "PUT"}:
            await self.app(scope, receive, secure)
            return
        req = Request(scope, receive)
        data = bytearray()
        async for chunk in req.stream():
            if len(data) + len(chunk) > 16384:
                response = await run_in_threadpool(denied, self.store, 413, "request_too_large")
                await response(scope, receive, secure)
                return
            data.extend(chunk)
        try:
            if (
                req.headers.get("content-type", "").split(";")[0].strip().lower()
                != "application/json"
            ):
                raise ValueError("json required")
            if not isinstance(strict_json(bytes(data)), dict):
                raise ValueError("object required")
        except (ValueError, RecursionError, OverflowError):
            response = await run_in_threadpool(denied, self.store, 422, "invalid_input")
            await response(scope, receive, secure)
            return
        sent = False

        async def replay() -> Message:
            nonlocal sent
            if sent:
                return await receive()
            sent = True
            return {"type": "http.request", "body": bytes(data), "more_body": False}

        await self.app(scope, replay, secure)
