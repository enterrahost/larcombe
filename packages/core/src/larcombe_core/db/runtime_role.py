"""Shared runtime database-role privilege guard (ADR 0004; G5 dispatcher reuses it)."""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.engine import Engine


def assert_runtime_role(engine: Engine) -> None:
    """Fail closed unless the connection uses the non-owner, non-superuser runtime role."""
    with engine.connect() as conn:
        row = conn.execute(
            text(
                "SELECT current_user, rolsuper, rolbypassrls FROM pg_roles "
                "WHERE rolname = current_user"
            )
        ).one()
        current_user, is_super, bypass_rls = row
        if is_super or bypass_rls:
            raise RuntimeError(
                "runtime database role must not be SUPERUSER or BYPASSRLS; "
                "use the larcombe_app role"
            )
        owner = conn.execute(
            text(
                "SELECT tableowner FROM pg_tables WHERE schemaname = 'public' "
                "AND tablename = 'users'"
            )
        ).scalar()
        if owner == current_user:
            raise RuntimeError(
                "runtime database role must not own Larcombe tables; use the larcombe_app role"
            )
