"""Worker HTTP API: bearer auth, allowlist, rate limit, outbox and delivery (ADR 0007 §7)."""

from __future__ import annotations

import ipaddress
import json
import math
from dataclasses import dataclass

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from larcombe_core import clock
from larcombe_core.audit import write_audit
from larcombe_core.compliance.engine import ComplianceEngine
from larcombe_core.db.models import Tenant
from larcombe_core.db.models_g5 import WorkerIpAllowlist, WorkerToken
from larcombe_core.db.repository import tenant_repository
from larcombe_core.db.tenant import bind_tenant
from larcombe_core.g5.campaigns import G5Error
from larcombe_core.g5.delivery import handle_delivery
from larcombe_core.g5.dispatch import lease_next
from larcombe_core.g5.tokens import hash_worker_token, parse_bearer, worker_token_secret
from larcombe_core.g6.replies import handle_reply

MAX_BODY = 64 * 1024
RATE_WINDOW_SECONDS = 60


@dataclass
class WorkerContext:
    token_id: str
    tenant_id: str
    token_name: str
    scopes: tuple[str, ...]
    client_ip: str | None
    allowed: bool
    allowlist_count: int
    rate_limit_per_minute: int


class ApiError(Exception):
    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(code)
        self.status_code = status_code
        self.code = code
        self.message = message


def _error(status_code: int, code: str, message: str, headers: dict | None = None):
    return JSONResponse(
        {"error": code, "message": message},
        status_code=status_code,
        headers={"Cache-Control": "no-store", **(headers or {})},
    )


def _auth_failed(request: Request) -> JSONResponse:
    engine = request.app.state.engine
    ip = getattr(request.state, "client_ip", None)
    try:
        with Session(engine) as session:
            write_audit(
                session, actor_type="anonymous", action="worker.auth_failed",
                target_type="worker", target_id="backend",
                after={"method": request.method, "path": request.url.path},
                ip=ip,
            )
            session.commit()
    except Exception:
        pass
    return _error(401, "worker_auth_required", "Authentication required.")


def _authorise(
    request: Request, *, required_scope: str | None, check_ip: bool
) -> tuple[WorkerContext | None, JSONResponse | None]:
    raw = parse_bearer(request.headers.get("authorization"))
    if raw is None:
        return None, _auth_failed(request)
    settings = request.app.state.settings
    cfg = request.app.state.cfg
    secret = worker_token_secret(settings, cfg)
    token_hash = hash_worker_token(secret, raw)
    engine = request.app.state.engine
    now = clock.now()
    ip = getattr(request.state, "client_ip", None)
    with Session(engine) as session:
        token = session.scalar(select(WorkerToken).where(WorkerToken.token_hash == token_hash))
        if token is None or token.revoked_at is not None:
            session.close()
            return None, _auth_failed(request)
        tenant = session.get(Tenant, token.tenant_id)
        if tenant is None or tenant.status != "active":
            return None, _error(403, "tenant_inactive", "Workspace is not active.")
        if required_scope is not None and required_scope not in list(token.scopes or []):
            return None, _error(403, "insufficient_scope", "Token scope is insufficient.")
        locked = session.scalar(
            select(WorkerToken)
            .where(WorkerToken.id == token.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if locked is None or locked.revoked_at is not None:
            session.close()
            return None, _auth_failed(request)
        limit = settings.worker_rate_limit_per_minute
        window_start = locked.rate_window_started_at
        if window_start is None or (now - window_start).total_seconds() >= RATE_WINDOW_SECONDS:
            locked.rate_window_started_at = now
            locked.rate_window_count = 1
        elif locked.rate_window_count >= limit:
            retry = max(
                1, math.ceil(RATE_WINDOW_SECONDS - (now - window_start).total_seconds())
            )
            session.commit()
            return None, _error(
                429, "rate_limited", "Too many requests.", {"Retry-After": str(retry)}
            )
        else:
            locked.rate_window_count += 1
        locked.last_used_at = now
        session.commit()
        bind_tenant(session, token.tenant_id)
        allow_rows = list(
            session.scalars(
                select(WorkerIpAllowlist).where(
                    WorkerIpAllowlist.tenant_id == token.tenant_id
                )
            ).all()
        )
        allowed = False
        if ip:
            try:
                address = ipaddress.ip_address(ip)
                allowed = any(
                    address in ipaddress.ip_network(str(row.cidr), strict=False)
                    for row in allow_rows
                )
            except ValueError:
                allowed = False
        if check_ip and not allowed:
            write_audit(
                session, tenant_id=token.tenant_id, actor_type="worker",
                actor_id=str(token.id), action="worker.ip_denied",
                target_type="worker", target_id=str(token.id),
                after={
                    "method": request.method, "path": request.url.path,
                    "context": "worker",
                },
                ip=ip,
            )
            session.commit()
            return None, _error(403, "ip_denied", "Source address is not allowed.")
        return WorkerContext(
            token_id=str(token.id),
            tenant_id=str(token.tenant_id),
            token_name=token.name,
            scopes=tuple(token.scopes or []),
            client_ip=ip,
            allowed=allowed,
            allowlist_count=len(allow_rows),
            rate_limit_per_minute=limit,
        ), None


async def _read_json(request: Request) -> dict:
    content_type = request.headers.get("content-type", "")
    if not content_type.split(";", 1)[0].strip().lower() == "application/json":
        raise ApiError(415, "json_required", "Content-Type must be application/json.")
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > MAX_BODY:
        raise ApiError(413, "payload_too_large", "Request body is too large.")
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > MAX_BODY:
            raise ApiError(413, "payload_too_large", "Request body is too large.")
        chunks.append(chunk)
    raw = b"".join(chunks)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise ApiError(400, "bad_json", "Request body is not valid JSON.") from None
    if not isinstance(data, dict):
        raise ApiError(422, "validation_failed", "Request is not valid.")
    return data


def build_worker_router() -> APIRouter:
    router = APIRouter(prefix="/api/v1")

    @router.get("/outbox/next")
    def outbox_next(request: Request):
        ctx, error = _authorise(request, required_scope="outbox:read", check_ip=True)
        if error is not None:
            return error
        assert ctx is not None
        settings = request.app.state.settings
        cipher = request.app.state.cipher
        engine_db = request.app.state.engine
        with Session(engine_db) as session:
            repo = tenant_repository(session, ctx.tenant_id, cipher=cipher)
            engine_obj = ComplianceEngine(repo, cipher)
            payload, retry_after = lease_next(
                repo, engine_obj, cipher, token_id=ctx.token_id, now=clock.now(),
                settings=settings, actor_id=ctx.token_id,
            )
        if payload is None:
            headers = {"Cache-Control": "no-store"}
            if retry_after is not None:
                headers["Retry-After"] = str(max(1, int(retry_after)))
            return Response(status_code=204, headers=headers)
        return JSONResponse(payload, headers={"Cache-Control": "no-store"})

    @router.post("/delivery")
    async def delivery(request: Request):
        ctx, error = _authorise(request, required_scope="delivery:write", check_ip=True)
        if error is not None:
            return error
        assert ctx is not None
        try:
            data = await _read_json(request)
            settings = request.app.state.settings
            cipher = request.app.state.cipher
            engine_db = request.app.state.engine
            with Session(engine_db) as session:
                repo = tenant_repository(session, ctx.tenant_id, cipher=cipher)
                engine_obj = ComplianceEngine(repo, cipher)
                result = handle_delivery(
                    repo, engine_obj, payload=data, settings=settings, now=clock.now(),
                    worker_token_id=ctx.token_id, actor_id=ctx.token_id,
                )
            return JSONResponse(result, headers={"Cache-Control": "no-store"})
        except G5Error as exc:
            return _error(
                exc.status_code,
                exc.code,
                (
                    "Request is not valid."
                    if exc.status_code == 422
                    else "Request could not be completed."
                ),
            )
        except ApiError as exc:
            return _error(exc.status_code, exc.code, exc.message)

    @router.post("/replies")
    async def replies(request: Request):
        ctx, error = _authorise(request, required_scope="replies:write", check_ip=True)
        if error is not None:
            return error
        assert ctx is not None
        try:
            data = await _read_json(request)
            settings = request.app.state.settings
            cfg = request.app.state.cfg
            cipher = request.app.state.cipher
            engine_db = request.app.state.engine
            with Session(engine_db) as session:
                repo = tenant_repository(session, ctx.tenant_id, cipher=cipher)
                engine_obj = ComplianceEngine(repo, cipher)
                result = handle_reply(
                    repo, engine_obj, cipher, payload=data, now=clock.now(),
                    base_url=f"{cfg.origin}{cfg.root_path}", settings=settings,
                    actor_type="worker", actor_id=ctx.token_id,
                )
            status_code = 200 if result.get("idempotent") else 201
            return JSONResponse(
                result, status_code=status_code, headers={"Cache-Control": "no-store"}
            )
        except G5Error as exc:
            return _error(
                exc.status_code, exc.code,
                "Request is not valid." if exc.status_code == 422
                else "Request could not be completed.",
            )
        except ApiError as exc:
            return _error(exc.status_code, exc.code, exc.message)

    @router.post("/whoami")
    def whoami(request: Request):
        ctx, error = _authorise(request, required_scope=None, check_ip=False)
        if error is not None:
            return error
        assert ctx is not None
        return JSONResponse(
            {
                "tenant_id": ctx.tenant_id,
                "token_id": ctx.token_id,
                "token_name": ctx.token_name,
                "scopes": list(ctx.scopes),
                "client_ip": ctx.client_ip,
                "allowed": ctx.allowed,
                "allowlist_count": ctx.allowlist_count,
                "rate_limit_per_minute": ctx.rate_limit_per_minute,
            },
            headers={"Cache-Control": "no-store"},
        )

    return router
