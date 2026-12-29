"""Shared helpers for the G3 integration tests (not a test module)."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from larcombe_core.app import create_app
from larcombe_core.auth import passkey, totp
from larcombe_core.auth.bootstrap import bootstrap
from larcombe_core.db.repository import tenant_repository
from larcombe_core.db.tenant import bind_tenant


def csrf(client: TestClient) -> str:
    value = client.cookies.get("larcombe_csrf")
    assert value
    return value


def post_json(client: TestClient, url: str, payload: dict | None = None, **kwargs: Any):
    headers = {"X-CSRF-Token": csrf(client)}
    headers.update(kwargs.pop("headers", {}))
    return client.post(
        url, json=payload if payload is not None else {}, headers=headers, **kwargs
    )


def post_form(
    client: TestClient, url: str, data: dict | None = None, **kwargs: Any
):
    body = {"csrf_token": csrf(client)}
    if data:
        body.update(data)
    return client.post(url, data=body, **kwargs)


def post_multipart(
    client: TestClient,
    url: str,
    *,
    content: bytes,
    filename: str = "contacts.csv",
    data: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
):
    body = {"csrf_token": csrf(client)}
    if data:
        body.update(data)
    return client.post(
        url,
        data=body,
        files={"file": (filename, content, "text/csv")},
        headers=headers or {},
    )


def make_client(settings) -> tuple[Any, TestClient]:
    app = create_app(settings)
    client = TestClient(
        app, base_url="http://localhost:8000", client=("127.0.0.1", 50000),
        follow_redirects=False,
    )
    return app, client


def fake_registration(monkeypatch, *, credential_id: str = "cred-1") -> None:
    def fake(**kwargs):
        return passkey.RegisteredCredential(
            credential_id=credential_id,
            public_key=b"public-key-bytes",
            sign_count=0,
            transports=["internal"],
            aaguid=None,
            backup_eligible=False,
            backup_state=False,
        )

    monkeypatch.setattr(passkey, "verify_registration", fake)


def enrol(
    settings,
    monkeypatch,
    clock,
    *,
    tenant_slug: str | None = None,
    email: str | None = None,
    credential_id: str | None = None,
) -> dict[str, Any]:
    """Create an app/client, bootstrap a tenant and enrol passkey+TOTP."""
    suffix = uuid.uuid4().hex[:10]
    slug = tenant_slug or f"g3-{suffix}"
    owner_email = email or f"owner-{suffix}@acme.example"
    credential_id = credential_id or f"cred-{uuid.uuid4().hex[:10]}"
    result = bootstrap(
        tenant_slug=slug, email=owner_email, role="owner", settings=settings
    )
    invite_token = result["invite_url"].rsplit("/invite/", 1)[1]
    app, client = make_client(settings)
    fake_registration(monkeypatch, credential_id=credential_id)
    client.get("/login")
    begin = post_json(
        client,
        "/auth/passkey/register/begin",
        {"invite_token": invite_token, "name": "Laptop"},
    )
    assert begin.status_code == 200, begin.text
    complete = post_json(
        client,
        "/auth/passkey/register/complete",
        {
            "invite_token": invite_token,
            "challenge_id": begin.json()["challenge_id"],
            "credential": {"id": credential_id, "rawId": credential_id},
            "name": "Laptop",
        },
    )
    assert complete.status_code == 200, complete.text
    setup = post_json(client, "/auth/totp/setup")
    assert setup.status_code == 200, setup.text
    secret = setup.json()["secret"]
    step = int(clock.now.timestamp()) // 30
    confirm = post_json(client, "/auth/totp/confirm", {"code": totp.hotp(secret, step)})
    assert confirm.status_code == 200, confirm.text
    return {
        "app": app,
        "client": client,
        "tenant_id": result["tenant_id"],
        "tenant_slug": slug,
        "email": owner_email,
        "user_id": result["user_id"],
        "secret": secret,
        "invite_token": invite_token,
        "step": step,
    }


def totp_login(client: TestClient, email: str, secret: str, clock, offset: int = 1):
    client.get("/login")
    clock.advance(30)
    step = int(clock.now.timestamp()) // 30 + offset
    return post_json(
        client, "/auth/totp/login", {"email": email, "code": totp.hotp(secret, step)}
    )


def step_up(client: TestClient, secret: str, clock) -> None:
    """Complete a TOTP step-up at the current (frozen) time."""
    step = int(clock.now.timestamp()) // 30
    response = post_json(
        client, "/auth/step-up", {"method": "totp", "code": totp.hotp(secret, step)}
    )
    assert response.status_code == 200, response.text


def audit_rows(owner_engine: Engine, tenant_id, action: str | None = None) -> list[Any]:
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        statement = (
            "SELECT action, actor_type, actor_id, target_type, target_id, "
            "before_json, after_json FROM audit_log WHERE tenant_id = :t"
        )
        params: dict[str, Any] = {"t": tenant_id}
        if action is not None:
            statement += " AND action = :a"
            params["a"] = action
        statement += " ORDER BY id"
        return list(session.execute(text(statement), params).all())


def audit_after(owner_engine: Engine, tenant_id, action: str) -> list[dict]:
    return [row.after_json for row in audit_rows(owner_engine, tenant_id, action)]


def seed_policy(
    owner_engine: Engine,
    cipher,
    tenant_id,
    *,
    name: str,
    module_id: str = "popia",
    strictness: int | None = None,
    sticky_mark: str | bool | None = True,
    config: dict | None = None,
) -> Any:
    if strictness is None:
        strictness = 50 if module_id == "popia" else 10
    if sticky_mark is True:
        sticky_mark = "popia" if module_id == "popia" else None
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant_id, cipher=cipher)
        policy = repo.add_policy(
            name=name,
            module_id=module_id,
            strictness=strictness,
            sticky_mark=sticky_mark,
            config=config or {},
        )
        session.commit()
        session.refresh(policy)
        return policy


def seed_contact(
    owner_engine: Engine,
    cipher,
    tenant_id,
    *,
    email: str,
    first_name: str | None = None,
    last_name: str | None = None,
    company: str | None = None,
    country: str | None = None,
) -> Any:
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant_id, cipher=cipher)
        contact = repo.add_contact(
            email=email,
            first_name=first_name,
            last_name=last_name,
            company=company,
            country=country,
        )
        session.commit()
        session.refresh(contact)
        return contact


def seed_list(
    owner_engine: Engine,
    cipher,
    tenant_id,
    *,
    name: str,
    policy_id=None,
) -> Any:
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant_id, cipher=cipher)
        list_row = repo.add_list(name, policy_id=policy_id)
        session.commit()
        session.refresh(list_row)
        return list_row


def seed_membership(
    owner_engine: Engine, cipher, tenant_id, list_id, contact_id
) -> None:
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant_id, cipher=cipher)
        repo.add_list_member(list_id, contact_id)
        session.commit()


def popia_config(**overrides: str) -> dict[str, str]:
    config = {
        "legal_name": "Acme (Pty) Ltd",
        "postal_address": "1 Test Street",
        "opt_out_line": "Reply STOP to opt out",
    }
    config.update(overrides)
    return config


def can_spam_config(**overrides: str) -> dict[str, str]:
    config = {
        "postal_address": "1 Test Street",
        "opt_out_line": "Reply STOP to opt out",
    }
    config.update(overrides)
    return config


def create_policy(
    client: TestClient,
    *,
    name: str,
    module_id: str = "popia",
    config: dict[str, str] | None = None,
    module_version: str | None = None,
) -> str:
    if config is None:
        config = popia_config() if module_id == "popia" else can_spam_config()
    payload: dict[str, Any] = {
        "name": name, "module_id": module_id, "config": config
    }
    if module_version is not None:
        payload["module_version"] = module_version
    response = post_json(client, "/policies", payload)
    assert response.status_code == 201, response.text
    return response.json()["id"]


def create_list(
    client: TestClient, *, name: str, policy_id: str | None = None
) -> str:
    payload: dict[str, Any] = {"name": name}
    if policy_id is not None:
        payload["policy_id"] = policy_id
    response = post_json(client, "/lists", payload)
    assert response.status_code == 201, response.text
    return response.json()["id"]


def create_contact(client: TestClient, *, email: str, **fields: Any) -> str:
    response = post_json(client, "/contacts", {"email": email, **fields})
    assert response.status_code == 201, response.text
    return response.json()["id"]
