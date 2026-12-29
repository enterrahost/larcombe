"""Transaction-local tenant context for row-level security.

The database reads ``larcombe.tenant_id`` through ``larcombe.current_tenant_id()``.
The setting is always transaction-local (``set_config(..., true)``): it is set
when a session begins and is discarded at commit or rollback, so a pooled
connection can never leak one tenant's context into the next transaction.
"""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import event, text
from sqlalchemy.engine import Connection
from sqlalchemy.orm import Session, SessionTransaction

TENANT_SETTING = "larcombe.tenant_id"
TENANT_INFO_KEY = "larcombe_tenant_id"


def bind_tenant(session: Session, tenant_id: UUID | str) -> str:
    """Bind a session to one tenant for its current and later transactions.

    Raises ``ValueError`` for an empty or malformed tenant id. If the session
    already has an open transaction, the setting is applied to it immediately;
    otherwise the ``after_begin`` listener applies it when the transaction
    starts.
    """
    tid = str(UUID(str(tenant_id)))
    existing = session.info.get(TENANT_INFO_KEY)
    if existing is not None and existing != tid:
        raise ValueError(
            "session is already bound to another tenant; use clear_tenant() or a new session"
        )
    session.info[TENANT_INFO_KEY] = tid
    if session.in_transaction():
        session.execute(
            text("SELECT set_config(:setting, :value, true)"),
            {"setting": TENANT_SETTING, "value": tid},
        )
    return tid


def clear_tenant(session: Session) -> None:
    """Remove the tenant binding and clear the local setting if a transaction is open."""
    session.info.pop(TENANT_INFO_KEY, None)
    if session.in_transaction():
        session.execute(
            text("SELECT set_config(:setting, '', true)"),
            {"setting": TENANT_SETTING},
        )


def current_tenant_setting(connection: Connection) -> str | None:
    """Read the transaction-local tenant setting for diagnostics and tests."""
    return connection.execute(
        text("SELECT current_setting(:setting, true)"), {"setting": TENANT_SETTING}
    ).scalar()


@event.listens_for(Session, "after_begin")
def _apply_tenant_context(
    session: Session, transaction: SessionTransaction, connection: Connection
) -> None:
    """Set the transaction-local tenant id whenever a session transaction starts.

    A session without a tenant binding clears the setting so an unset or
    empty value reaches the database as NULL and RLS fails closed.
    """
    tenant_id = session.info.get(TENANT_INFO_KEY) or ""
    connection.execute(
        text("SELECT set_config(:setting, :value, true)"),
        {"setting": TENANT_SETTING, "value": tenant_id},
    )
