"""Fixtures for G2 browser tests.

The G2 browser test starts the real application on an ephemeral loopback port
against a freshly migrated ``larcombe_test`` database and drives it with
Playwright's sync API. Only databases whose name ends in ``_test`` are accepted.

The app process uses the non-owner runtime role (``TEST_APP_DATABASE_URL``);
bootstrap uses the privileged role (``TEST_DATABASE_URL``), mirroring the
deployment split in ADR 0004.
"""

from __future__ import annotations

import base64
import os
import secrets
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

import pytest
from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from sqlalchemy import create_engine, text

ROOT = Path(__file__).resolve().parents[2]


def _require_test_url(env_name: str) -> str:
    """Return a database URL that names a ``*_test`` database, or fail."""
    url = os.environ.get(env_name)
    if not url:
        raise RuntimeError(
            f"{env_name} is not set; the G2 browser test needs the larcombe_test database"
        )
    db_name = url.rsplit("/", 1)[-1].split("?", 1)[0]
    if not db_name.endswith("_test"):
        raise RuntimeError(f"{env_name} must name a *_test database, refusing {db_name!r}")
    return url


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@dataclass(frozen=True)
class LiveApp:
    """A running app process plus the settings its test client needs."""

    origin: str
    admin_database_url: str
    app_database_url: str
    session_secret: str
    master_key: str
    blind_index_key: str
    web_dir: Path
    env: dict[str, str]


@pytest.fixture(scope="session", autouse=True)
def e2e_database() -> None:
    """Rebuild ``larcombe_test`` from an empty schema and migrate to head."""
    owner_url = _require_test_url("TEST_DATABASE_URL")
    _require_test_url("TEST_APP_DATABASE_URL")
    admin_engine = create_engine(owner_url, isolation_level="AUTOCOMMIT")
    with admin_engine.connect() as conn:
        conn.execute(text("DROP SCHEMA IF EXISTS larcombe CASCADE"))
        conn.execute(text("DROP SCHEMA IF EXISTS public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    admin_engine.dispose()
    cfg = AlembicConfig(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    cfg.set_main_option("sqlalchemy.url", owner_url)
    alembic_command.upgrade(cfg, "head")


@pytest.fixture(scope="session")
def live_app(e2e_database: None) -> LiveApp:
    """Start the real app on a loopback port and wait for ``/healthz``."""
    owner_url = _require_test_url("TEST_DATABASE_URL")
    app_url = _require_test_url("TEST_APP_DATABASE_URL")
    port = _free_port()
    origin = f"http://localhost:{port}"
    session_secret = secrets.token_urlsafe(48)
    master_key = base64.b64encode(b"m" * 32).decode()
    blind_index_key = base64.b64encode(b"b" * 32).decode()
    web_dir = ROOT / "web"

    env = dict(os.environ)
    env.update(
        {
            "LARCOMBE_DATABASE_URL": app_url,
            "LARCOMBE_ADMIN_DATABASE_URL": owner_url,
            "LARCOMBE_ORIGIN": origin,
            "LARCOMBE_RP_ID": "localhost",
            "LARCOMBE_ROOT_PATH": "",
            "LARCOMBE_WEB_DIR": str(web_dir),
            "LARCOMBE_SESSION_SECRET": session_secret,
            "LARCOMBE_COOKIE_SECURE": "false",
            "LARCOMBE_MASTER_KEY": master_key,
            "LARCOMBE_BLIND_INDEX_KEY": blind_index_key,
            "LARCOMBE_KEY_ID": "e2e-key-1",
            "LARCOMBE_KEY_VERSION": "1",
            "LARCOMBE_AUDIT_KEY": base64.b64encode(b"9" * 32).decode("ascii"),
            "ADMIN_ALLOWED_IPS": "127.0.0.1/32,::1/128",
            "TRUSTED_PROXY_IPS": "",
        }
    )

    command = [
        sys.executable,
        "-m",
        "uvicorn",
        "larcombe_core.app:create_app",
        "--factory",
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
    ]
    process = subprocess.Popen(
        command,
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    deadline = time.monotonic() + 30
    ready = False
    while time.monotonic() < deadline:
        if process.poll() is not None:
            output = process.stdout.read() if process.stdout else ""
            pytest.fail(f"app exited during startup with code {process.returncode}:\n{output}")
        try:
            with urllib.request.urlopen(f"{origin}/healthz", timeout=1) as response:
                if response.status == 200:
                    ready = True
                    break
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(0.1)
    if not ready:
        process.terminate()
        try:
            output = process.communicate(timeout=5)[0]
        except subprocess.TimeoutExpired:
            process.kill()
            output = process.communicate()[0]
        pytest.fail(f"app did not become healthy at {origin}/healthz:\n{output}")

    app = LiveApp(
        origin=origin,
        admin_database_url=owner_url,
        app_database_url=app_url,
        session_secret=session_secret,
        master_key=master_key,
        blind_index_key=blind_index_key,
        web_dir=web_dir,
        env=env,
    )
    yield app

    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
