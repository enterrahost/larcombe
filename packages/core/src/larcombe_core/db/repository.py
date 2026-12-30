"""Tenant-scoped repositories and the G1 ledger operations.

Every select, update and delete on tenant data goes through a repository
that carries an explicit ``tenant_id``; the session is bound to that tenant so
the database's forced row-level security sees the same value. No method takes
a tenant id from a caller-supplied row: a mismatched object is rejected
before it reaches the session.

Ledger helpers encode the ADR 0003 rules: one-shot claims take a tenant-scoped
advisory lock and always resolve the recipient to its current canonical key;
permanent suppression, the liftable send hold, consent and marks are separate
tables with their own immutability guarantees.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import and_, delete, func, insert, or_, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from larcombe_core.audit import write_audit
from larcombe_core.crypto import FieldCipher, normalise_email
from larcombe_core.db.models import (
    Campaign,
    CompanyAlias,
    ComplianceEvent,
    CompliancePolicy,
    Contact,
    DeliveryEvent,
    LedgerConsent,
    LedgerMark,
    LedgerNeverMail,
    LedgerOneShot,
    LedgerSendHold,
    List,
    ListMembership,
    Message,
    ReplyEvent,
    Setting,
)
from larcombe_core.db.tenant import bind_tenant
from larcombe_core.recipients import (
    derive_company_key,
    email_domain,
    is_corporate_domain,
    is_free_mail,
    normalise_domain,
    registrable_domain,
)

SUPPRESSION_REASONS = (
    "opt_out",
    "negative_reply",
    "hard_bounce",
    "complaint",
    "manual_suppression",
    "legal_hold",
    "imported_suppression",
)


class PolicyDowngradeError(ValueError):
    """Raised when a list policy would be replaced by a less strict policy."""


@dataclass(frozen=True)
class HoldLiftResult:
    """Outcome of applying a reply to an active send hold."""

    lifted_hold_id: UUID | None
    consent_id: UUID | None
    quarantined: bool
    reason: str


class _CachedTenantKeyStore:
    """Cache the active tenant DEK for one bulk import request."""

    def __init__(self, store: Any, tenant_id: UUID) -> None:
        self._store = store
        self._version, self._dek = store.load(tenant_id, None, create_active=True)

    def load(
        self, tenant_id: object, version: int | None = None, *,
        create_active: bool = False,
    ) -> tuple[int, bytes]:
        if version is None or int(version) == self._version:
            return self._version, self._dek
        return self._store.load(tenant_id, version, create_active=create_active)

    def active_version(self, tenant_id: object, *, create_active: bool = False) -> int:
        return self._version


class TenantScopedRepository:
    """Base repository; every statement is filtered by the bound tenant."""

    def __init__(
        self,
        session: Session,
        tenant_id: UUID | str,
        *,
        cipher: FieldCipher | None = None,
    ) -> None:
        self.session = session
        self.tenant_id = UUID(bind_tenant(session, tenant_id))
        self._cipher = cipher

    @property
    def cipher(self) -> FieldCipher:
        """Return the field cipher, loading it from environment settings on first use."""
        if self._cipher is None:
            self._cipher = FieldCipher.from_settings()
        return self._cipher

    # --- generic tenant-scoped CRUD ---------------------------------------
    def select(self, model: type[Any], *criteria: Any) -> Any:
        """Return a select for tenant rows of ``model`` with tenant_id fixed."""
        if not hasattr(model, "tenant_id"):
            raise TypeError(f"{model!r} is not a tenant-owned model")
        return select(model).where(model.tenant_id == self.tenant_id, *criteria)

    def all(self, model: type[Any], *criteria: Any) -> list[Any]:
        """Return every tenant row of ``model`` matching the criteria."""
        return list(self.session.scalars(self.select(model, *criteria)).all())

    def get(self, model: type[Any], row_id: UUID | str) -> Any | None:
        """Return one tenant row by id, or None when it is absent or another tenant's."""
        return self.session.scalar(
            self.select(model).where(model.id == UUID(str(row_id)))
        )

    def count(self, model: type[Any], *criteria: Any) -> int:
        """Count tenant rows of ``model`` matching the criteria."""
        stmt = self.select(model, *criteria).with_only_columns(func.count()).order_by(None)
        return int(self.session.scalar(stmt) or 0)

    def add(self, obj: Any) -> Any:
        """Add a tenant-owned model instance after checking its tenant_id."""
        if getattr(obj, "tenant_id", None) != self.tenant_id:
            raise ValueError("row tenant_id does not match the repository tenant")
        self.session.add(obj)
        self.session.flush()
        return obj

    def update(self, model: type[Any], row_id: UUID | str, **values: Any) -> int:
        """Update one tenant row; tenant_id and id are never writable."""
        if "tenant_id" in values or "id" in values:
            raise ValueError("tenant_id and id are immutable")
        if not values:
            return 0
        stmt = (
            update(model)
            .where(model.tenant_id == self.tenant_id, model.id == UUID(str(row_id)))
            .values(**values)
        )
        return int(self.session.execute(stmt).rowcount)

    def delete(self, model: type[Any], row_id: UUID | str) -> int:
        """Delete one tenant row; cascade rules decide what else is removed."""
        stmt = delete(model).where(
            model.tenant_id == self.tenant_id, model.id == UUID(str(row_id))
        )
        return int(self.session.execute(stmt).rowcount)

    # --- small row factories used by the gate tests and the seed -----------
    def _encrypt(self, value: str | None, *, table: str, column: str, row_id: UUID) -> bytes | None:
        if value is None:
            return None
        return self.cipher.encrypt(
            value, tenant_id=self.tenant_id, table=table, column=column, row_id=row_id
        )

    def add_policy(
        self,
        *,
        name: str,
        module_id: str,
        module_version: str = "1.0.0",
        strictness: int,
        sticky_mark: str | None = None,
        module_contract_version: str | None = None,
        config: dict[str, Any] | None = None,
        created_by: UUID | None = None,
    ) -> CompliancePolicy:
        """Insert a compliance policy row (module activation is a G4 concern).

        ``sticky_mark`` is the authoritative mark the policy's module declares;
        attaching the policy and adding list members read it from this row.
        """
        policy = CompliancePolicy(
            tenant_id=self.tenant_id,
            name=name,
            module_id=module_id,
            module_version=module_version,
            module_contract_version=module_contract_version,
            strictness=strictness,
            sticky_mark=sticky_mark,
            config_json=config or {},
            created_by=created_by,
        )
        return self.add(policy)

    def add_list(self, name: str, *, policy_id: UUID | None = None) -> List:
        """Insert a list; policy_id stays NULL until a policy is attached."""
        return self.add(
            List(tenant_id=self.tenant_id, name=name, policy_id=policy_id)
        )

    def add_contact(
        self,
        *,
        email: str,
        first_name: str | None = None,
        last_name: str | None = None,
        company: str | None = None,
        country: str | None = None,
        aliases: Mapping[str, str] | None = None,
    ) -> Contact:
        """Insert a contact with encrypted fields, blind index and unified company key.

        ``aliases`` lets a bulk caller pass an already-loaded alias snapshot
        (taken under the tenant alias lock); when omitted the key is resolved
        through the normal lock-taking path.
        """
        contact_id = uuid4()
        normalised = normalise_email(email)
        contact = Contact(
            id=contact_id,
            tenant_id=self.tenant_id,
            email_enc=self._encrypt(
                normalised, table="contacts", column="email_enc", row_id=contact_id
            ),
            email_hash=self.cipher.email_hash(normalised),
            first_name_enc=self._encrypt(
                first_name, table="contacts", column="first_name_enc", row_id=contact_id
            ),
            last_name_enc=self._encrypt(
                last_name, table="contacts", column="last_name_enc", row_id=contact_id
            ),
            company_enc=self._encrypt(
                company, table="contacts", column="company_enc", row_id=contact_id
            ),
            company_key=(
                self._resolve_key(normalised, aliases)
                if aliases is not None
                else self.resolve_claim_recipient_key(normalised)
            ),
            country=country,
            key_id=self.cipher.key_metadata(self.tenant_id)[0],
            key_version=self.cipher.key_metadata(self.tenant_id)[1],
        )
        return self.add(contact)

    def add_list_member(
        self,
        list_id: UUID | str,
        contact_id: UUID | str,
        *,
        actor_type: str = "system",
        actor_id: UUID | None = None,
    ) -> ListMembership:
        """Add a contact to a list and write the list policy's sticky mark in the same tx.

        A policy with a sticky mark marks the new contact's email key and, for
        a corporate address, its company key (a free-mail address gets no
        redundant company row). A list without a policy or a policy with no
        sticky mark writes no mark.
        """
        list_row = self.get(List, list_id)
        contact = self.get(Contact, contact_id)
        if list_row is None or contact is None:
            raise LookupError("list or contact not found for this tenant")
        membership = ListMembership(
            tenant_id=self.tenant_id,
            list_id=UUID(str(list_id)),
            contact_id=UUID(str(contact_id)),
        )
        self.session.add(membership)
        self.session.flush()
        if list_row.policy_id is not None:
            policy = self.get(CompliancePolicy, list_row.policy_id)
            if policy is not None and policy.sticky_mark:
                self._mark_contact(
                    contact,
                    mark=policy.sticky_mark,
                    source_list_id=list_row.id,
                    actor_type=actor_type,
                    actor_id=actor_id,
                    evidence_ref=f"policy:{policy.id}",
                )
        return membership

    def existing_email_hashes(
        self, email_hashes: Sequence[str], *, chunk_size: int = 1000
    ) -> set[str]:
        """Return the subset of ``email_hashes`` that already exist for this tenant."""
        unique = [value for value in dict.fromkeys(email_hashes) if value]
        found: set[str] = set()
        for start in range(0, len(unique), chunk_size):
            chunk = unique[start : start + chunk_size]
            found.update(
                self.session.scalars(
                    select(Contact.email_hash).where(
                        Contact.tenant_id == self.tenant_id,
                        Contact.email_hash.in_(chunk),
                    )
                ).all()
            )
        return found

    def _bulk_cipher(self) -> FieldCipher:
        """Return a cipher that caches the active tenant DEK for bulk inserts."""
        cipher = self.cipher
        store = getattr(cipher, "_key_store", None)
        if store is None:
            return cipher
        clone = copy.copy(cipher)
        clone._key_store = _CachedTenantKeyStore(store, self.tenant_id)
        return clone

    def bulk_add_contacts_to_list(
        self,
        list_id: UUID | str,
        rows: Sequence[Mapping[str, Any]],
        *,
        aliases: Mapping[str, str],
        actor_type: str = "user",
        actor_id: UUID | str | None = None,
        chunk_size: int = 1000,
    ) -> list[UUID]:
        """Add validated contacts to a list using bounded bulk statements.

        The encryption envelope, blind indexes, company-key alias snapshot and
        sticky-mark ON CONFLICT semantics match ``add_contact`` +
        ``add_list_member``. Every attempted sticky mark still records a
        ``mark.added`` compliance event with its ``created`` flag. The caller
        owns the transaction so any failure rolls the whole import back.
        """
        list_row = self.get(List, list_id)
        if list_row is None:
            raise LookupError("list not found for this tenant")
        policy = (
            self.get(CompliancePolicy, list_row.policy_id)
            if list_row.policy_id is not None
            else None
        )
        bulk_cipher = self._bulk_cipher()
        key_id, key_version = bulk_cipher.key_metadata(self.tenant_id)
        contact_rows: list[dict[str, Any]] = []
        contact_meta: list[tuple[UUID, str, str]] = []

        def encrypted(value: str | None, column: str, row_id: UUID) -> bytes | None:
            if value is None:
                return None
            return bulk_cipher.encrypt(
                value,
                tenant_id=self.tenant_id,
                table="contacts",
                column=column,
                row_id=row_id,
            )

        for row in rows:
            email = normalise_email(str(row["email"]))
            contact_id = uuid4()
            email_hash = bulk_cipher.email_hash(email)
            company_key = derive_company_key(
                email,
                email_hash,
                self._alias_for(email_domain(email), aliases),
            )
            contact_rows.append(
                {
                    "id": contact_id,
                    "tenant_id": self.tenant_id,
                    "email_enc": encrypted(email, "email_enc", contact_id),
                    "email_hash": email_hash,
                    "first_name_enc": encrypted(
                        row.get("first_name"), "first_name_enc", contact_id
                    ),
                    "last_name_enc": encrypted(
                        row.get("last_name"), "last_name_enc", contact_id
                    ),
                    "company_enc": encrypted(
                        row.get("company"), "company_enc", contact_id
                    ),
                    "company_key": company_key,
                    "country": row.get("country"),
                    "key_id": key_id,
                    "key_version": key_version,
                }
            )
            contact_meta.append((contact_id, email_hash, company_key))

        def chunks(items: Sequence[Any]) -> list[Sequence[Any]]:
            return [
                items[start : start + chunk_size]
                for start in range(0, len(items), chunk_size)
            ]

        for chunk in chunks(contact_rows):
            self.session.execute(insert(Contact), list(chunk))
        list_uuid = UUID(str(list_row.id))
        memberships = [
            {
                "tenant_id": self.tenant_id,
                "list_id": list_uuid,
                "contact_id": contact_id,
            }
            for contact_id, _email_hash, _company_key in contact_meta
        ]
        for chunk in chunks(memberships):
            self.session.execute(insert(ListMembership), list(chunk))

        if policy is not None and policy.sticky_mark:
            mark = policy.sticky_mark
            evidence_ref = f"policy:{policy.id}"
            actor_uuid = UUID(str(actor_id)) if actor_id is not None else None
            attempted: list[tuple[str, str]] = []
            mark_rows: list[dict[str, Any]] = []
            seen_keys: set[str] = set()
            for _contact_id, email_hash, company_key in contact_meta:
                pairs = [(f"e:{email_hash}", "email")]
                if not company_key.startswith("e:"):
                    pairs.append((company_key, "company"))
                for key, scope in pairs:
                    attempted.append((key, scope))
                    if key not in seen_keys:
                        seen_keys.add(key)
                        mark_rows.append(
                            {
                                "id": uuid4(),
                                "tenant_id": self.tenant_id,
                                "recipient_key": key,
                                "recipient_scope": scope,
                                "mark": mark,
                                "source_list_id": list_uuid,
                                "actor_type": actor_type,
                                "actor_id": actor_uuid,
                                "evidence_ref": evidence_ref,
                            }
                        )
            inserted: set[str] = set()
            for chunk in chunks(mark_rows):
                stmt = (
                    pg_insert(LedgerMark)
                    .values(list(chunk))
                    .on_conflict_do_nothing(
                        index_elements=["tenant_id", "recipient_key", "mark"]
                    )
                    .returning(LedgerMark.recipient_key)
                )
                inserted.update(self.session.scalars(stmt).all())
            events: list[dict[str, Any]] = []
            event_seen: set[str] = set()
            for key, scope in attempted:
                created = key in inserted and key not in event_seen
                event_seen.add(key)
                events.append(
                    {
                        "tenant_id": self.tenant_id,
                        "event_type": "mark.added",
                        "decision": "allowed",
                        "effects_json": {
                            "recipient_key": key,
                            "recipient_scope": scope,
                            "mark": mark,
                            "created": created,
                        },
                        "actor_type": "system",
                        "actor_id": None,
                    }
                )
            for chunk in chunks(events):
                self.session.execute(insert(ComplianceEvent), list(chunk))
        return [contact_id for contact_id, _hash, _company in contact_meta]

    def remove_list_member(self, list_id: UUID | str, contact_id: UUID | str) -> int:
        """Remove one membership only; contacts, ledgers, marks and audit remain."""
        stmt = delete(ListMembership).where(
            ListMembership.tenant_id == self.tenant_id,
            ListMembership.list_id == UUID(str(list_id)),
            ListMembership.contact_id == UUID(str(contact_id)),
        )
        return int(self.session.execute(stmt).rowcount)

    def add_campaign(
        self,
        *,
        list_id: UUID | str,
        policy_id: UUID | str,
        name: str,
        message_kind: str,
        template_json: dict[str, Any] | None = None,
    ) -> Campaign:
        """Insert a campaign bound to a list and policy."""
        campaign = Campaign(
            tenant_id=self.tenant_id,
            list_id=UUID(str(list_id)),
            policy_id=UUID(str(policy_id)),
            name=name,
            message_kind=message_kind,
            template_json=template_json or {},
        )
        return self.add(campaign)

    def add_message(
        self,
        *,
        campaign_id: UUID | str,
        contact_id: UUID | str,
        policy_id: UUID | str,
        message_kind: str,
        subject: str | None = None,
        body: str | None = None,
        sending_domain: str | None = None,
    ) -> Message:
        """Insert a draft message with encrypted subject and body."""
        message_id = uuid4()
        message = Message(
            id=message_id,
            tenant_id=self.tenant_id,
            campaign_id=UUID(str(campaign_id)),
            contact_id=UUID(str(contact_id)),
            policy_id=UUID(str(policy_id)),
            message_kind=message_kind,
            state="draft",
            subject_enc=self._encrypt(
                subject, table="messages", column="subject_enc", row_id=message_id
            ),
            body_enc=self._encrypt(
                body, table="messages", column="body_enc", row_id=message_id
            ),
            key_id=self.cipher.key_metadata(self.tenant_id)[0],
            key_version=self.cipher.key_metadata(self.tenant_id)[1],
            sending_domain=sending_domain,
        )
        return self.add(message)

    def add_reply_event(
        self,
        *,
        message_id: UUID | str | None,
        body: str | None = None,
        intent: str | None = None,
        from_email: str | None = None,
        headers_json: dict[str, Any] | None = None,
        evidence_ref: str | None = None,
        provider_message_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> ReplyEvent:
        """Insert a reply event; message_id None keeps an unmatched reply quarantined."""
        reply_id = uuid4()
        reply = ReplyEvent(
            id=reply_id,
            tenant_id=self.tenant_id,
            message_id=UUID(str(message_id)) if message_id is not None else None,
            from_email_hash=(
                self.cipher.email_hash(from_email) if from_email is not None else None
            ),
            intent=intent,
            body_enc=self._encrypt(
                body, table="reply_events", column="body_enc", row_id=reply_id
            ),
            key_id=self.cipher.key_metadata(self.tenant_id)[0],
            key_version=self.cipher.key_metadata(self.tenant_id)[1],
            headers_json=headers_json,
            evidence_ref=evidence_ref,
            provider_message_id=provider_message_id,
            idempotency_key=idempotency_key,
        )
        return self.add(reply)

    def add_delivery_event(
        self,
        *,
        message_id: UUID | str,
        status: str,
        idempotency_key: str,
        definitive: bool | None = None,
        provider_message_id: str | None = None,
        raw_json: dict[str, Any] | None = None,
    ) -> DeliveryEvent:
        """Insert an append-only delivery event."""
        event = DeliveryEvent(
            tenant_id=self.tenant_id,
            message_id=UUID(str(message_id)),
            status=status,
            definitive=definitive,
            provider_message_id=provider_message_id,
            idempotency_key=idempotency_key,
            raw_json=raw_json,
        )
        return self.add(event)

    def add_compliance_event(
        self,
        *,
        event_type: str,
        decision: str | None = None,
        reason_code: str | None = None,
        explanation: str | None = None,
        source_ids: list[str] | None = None,
        effects_json: dict[str, Any] | None = None,
        message_id: UUID | str | None = None,
        policy_id: UUID | str | None = None,
        module_id: str | None = None,
        module_version: str | None = None,
        actor_type: str = "system",
        actor_id: str | None = None,
        request_id: str | None = None,
    ) -> ComplianceEvent:
        """Append a compliance event recording a decision or ledger transition."""
        event = ComplianceEvent(
            tenant_id=self.tenant_id,
            event_type=event_type,
            decision=decision,
            reason_code=reason_code,
            explanation=explanation,
            source_ids=source_ids or [],
            effects_json=effects_json,
            message_id=UUID(str(message_id)) if message_id is not None else None,
            policy_id=UUID(str(policy_id)) if policy_id is not None else None,
            module_id=module_id,
            module_version=module_version,
            actor_type=actor_type,
            actor_id=actor_id,
            request_id=request_id,
        )
        return self.add(event)

    def put_setting(
        self, key: str, value: dict[str, Any], *, updated_by: UUID | None = None
    ) -> None:
        """Insert or update one tenant setting."""
        stmt = pg_insert(Setting).values(
            tenant_id=self.tenant_id,
            key=key,
            value_json=value,
            updated_by=updated_by,
        )
        stmt = stmt.on_conflict_do_update(
            index_elements=["tenant_id", "key"],
            set_={
                "value_json": stmt.excluded.value_json,
                "updated_by": stmt.excluded.updated_by,
                "updated_at": func.now(),
            },
        )
        self.session.execute(stmt)

    # --- company aliases and recipient key resolution ----------------------
    def _acquire_alias_lock(self) -> None:
        """Serialise alias edits and one-shot claims for this tenant."""
        self.session.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
            {"key": f"larcombe:company_alias:{self.tenant_id}"},
        )

    def _active_aliases(self) -> dict[str, str]:
        rows = self.session.scalars(
            select(CompanyAlias).where(
                CompanyAlias.tenant_id == self.tenant_id,
                CompanyAlias.deactivated_at.is_(None),
            )
        ).all()
        return {row.domain: row.canonical_company_key for row in rows}

    def alias_snapshot(self) -> dict[str, str]:
        """Take the tenant alias lock and return the active alias snapshot.

        Bulk callers (CSV import) use one snapshot for every row so a
        concurrent alias edit cannot change company keys mid-import.
        """
        self._acquire_alias_lock()
        return self._active_aliases()

    def _all_aliases(self) -> list[CompanyAlias]:
        """Return every alias mapping for the tenant, including deactivated history."""
        return list(
            self.session.scalars(
                select(CompanyAlias).where(CompanyAlias.tenant_id == self.tenant_id)
            ).all()
        )

    @staticmethod
    def _alias_for(domain: str, aliases: Mapping[str, str]) -> str | None:
        if not domain:
            return None
        if domain in aliases:
            return aliases[domain]
        if is_corporate_domain(domain):
            try:
                return aliases.get(registrable_domain(domain))
            except ValueError:
                return None
        return None

    def _resolve_key(self, email: str, aliases: Mapping[str, str]) -> str:
        domain = email_domain(email)
        email_hash = self.cipher.email_hash(email)
        return derive_company_key(email, email_hash, self._alias_for(domain, aliases))

    def resolve_claim_recipient_key(self, email: str, *, lock: bool = True) -> str:
        """Resolve an address to the current canonical key of its alias class."""
        if lock:
            self._acquire_alias_lock()
        return self._resolve_key(normalise_email(email), self._active_aliases())

    def _alias_class_keys(self, email: str, aliases: Sequence[CompanyAlias]) -> set[str]:
        """Return every ledger key in a recipient's alias class.

        The class always includes the exact-email key and, for a corporate
        address, the recipient's ``d:`` key. It then closes over every active
        or deactivated alias mapping that shares a domain or canonical key
        with the class, transitively. Deactivating a mapping therefore never
        removes c:<slug> or a mapped d: key from the class, so facts and live
        one-shot claims stay visible under the same scope.
        """
        normalised = normalise_email(email)
        email_hash = self.cipher.email_hash(normalised)
        keys = {f"e:{email_hash}"}
        domain = email_domain(normalised)
        if not domain or is_free_mail(domain) or not is_corporate_domain(domain):
            return keys
        try:
            registrable = registrable_domain(domain)
        except ValueError:
            return keys
        by_domain = {alias.domain: alias.canonical_company_key for alias in aliases}
        domains = {domain, registrable}
        canonical_keys: set[str] = set()
        for seed in list(domains):
            if seed in by_domain:
                canonical_keys.add(by_domain[seed])
        changed = True
        while changed:
            changed = False
            for alias in aliases:
                if (
                    alias.canonical_company_key in canonical_keys
                    and alias.domain not in domains
                ):
                    domains.add(alias.domain)
                    changed = True
            for seen in list(domains):
                mapped = by_domain.get(seen)
                if mapped is not None and mapped not in canonical_keys:
                    canonical_keys.add(mapped)
                    changed = True
        keys |= canonical_keys
        keys |= {f"d:{seen}" for seen in domains}
        return keys

    def _lookup_keys(self, email: str, aliases: Sequence[CompanyAlias]) -> set[str]:
        return self._alias_class_keys(email, aliases)

    def recipient_lookup_keys(self, email: str) -> set[str]:
        """Return every ledger key a lookup for this address must check."""
        return self._alias_class_keys(normalise_email(email), self._all_aliases())

    def add_company_alias(
        self,
        *,
        domain: str,
        canonical_company_key: str,
        note: str | None = None,
        created_by: UUID | None = None,
        actor_type: str = "system",
        actor_id: str | None = None,
    ) -> CompanyAlias:
        """Add an alias mapping a corporate domain to a canonical ``c:`` key.

        Free-mail and non-corporate domains are rejected. The tenant-scoped
        advisory lock serialises the edit against concurrent claims. The edit
        is audited and appended to the compliance event history in the same
        transaction.
        """
        normalised = normalise_domain(domain)
        if not normalised or "." not in normalised or not is_corporate_domain(normalised):
            raise ValueError("company aliases must be corporate domains, never free-mail")
        if not canonical_company_key.startswith("c:") or len(canonical_company_key) < 3:
            raise ValueError("a canonical company key must have the form c:<slug>")
        self._acquire_alias_lock()
        existing = self.session.scalar(
            select(CompanyAlias).where(
                CompanyAlias.tenant_id == self.tenant_id,
                CompanyAlias.domain == normalised,
            )
        )
        if existing is not None:
            raise ValueError(f"an alias for {normalised} already exists")
        alias = CompanyAlias(
            tenant_id=self.tenant_id,
            domain=normalised,
            canonical_company_key=canonical_company_key,
            note=note,
            created_by=created_by,
        )
        self.add(alias)
        if created_by is not None and actor_type == "system":
            actor_type = "user"
        if actor_id is None and created_by is not None:
            actor_id = str(created_by)
        write_audit(
            self.session,
            tenant_id=self.tenant_id,
            actor_type=actor_type,
            actor_id=actor_id,
            action="company_alias.create",
            target_type="company_alias",
            target_id=str(alias.id),
            after={
                "domain": normalised,
                "canonical_company_key": canonical_company_key,
                "deactivated": False,
            },
        )
        self.add_compliance_event(
            event_type="alias.created",
            effects_json={
                "domain": normalised,
                "canonical_company_key": canonical_company_key,
            },
            actor_type=actor_type,
            actor_id=actor_id,
        )
        return alias

    def deactivate_alias(
        self,
        alias_id: UUID | str,
        *,
        actor_type: str = "system",
        actor_id: str | None = None,
    ) -> int:
        """Deactivate an alias; history stays visible and ledger rows are never rewritten."""
        self._acquire_alias_lock()
        alias = self.get(CompanyAlias, alias_id)
        if alias is None or alias.deactivated_at is not None:
            return 0
        updated = int(
            self.session.execute(
                update(CompanyAlias)
                .where(
                    CompanyAlias.tenant_id == self.tenant_id,
                    CompanyAlias.id == UUID(str(alias_id)),
                    CompanyAlias.deactivated_at.is_(None),
                )
                .values(deactivated_at=func.now())
            ).rowcount
        )
        if updated != 1:
            return 0
        write_audit(
            self.session,
            tenant_id=self.tenant_id,
            actor_type=actor_type,
            actor_id=actor_id,
            action="company_alias.deactivate",
            target_type="company_alias",
            target_id=str(alias.id),
            before={
                "domain": alias.domain,
                "canonical_company_key": alias.canonical_company_key,
                "deactivated": False,
            },
            after={
                "domain": alias.domain,
                "canonical_company_key": alias.canonical_company_key,
                "deactivated": True,
            },
        )
        self.add_compliance_event(
            event_type="alias.deactivated",
            effects_json={
                "domain": alias.domain,
                "canonical_company_key": alias.canonical_company_key,
            },
            actor_type=actor_type,
            actor_id=actor_id,
        )
        return updated

    # --- one-shot claims ----------------------------------------------------
    def _policy_module(self, policy_id: UUID | None) -> tuple[str | None, str | None]:
        """Return the pinned module id and version for a policy, when it exists."""
        if policy_id is None:
            return None, None
        policy = self.get(CompliancePolicy, policy_id)
        if policy is None:
            return None, None
        return policy.module_id, policy.module_version

    def claim_one_shot(
        self,
        *,
        message_id: UUID | str,
        email: str,
        channel: str,
        policy_id: UUID | str | None = None,
        sending_domain: str | None = None,
    ) -> UUID | None:
        """Claim the one-approach slot for the recipient's alias class.

        Under the tenant-scoped advisory lock, refuse when any live claim
        (claimed or consumed) exists for any key in the recipient's alias
        class, including deactivated historical mappings; otherwise insert
        with the current canonical key. Returns the new row id, or None when
        refused. A claim or refusal appends a compliance event.
        """
        self._acquire_alias_lock()
        normalised = normalise_email(email)
        email_hash = self.cipher.email_hash(normalised)
        recipient_key = self._resolve_key(normalised, self._active_aliases())
        class_keys = self._alias_class_keys(normalised, self._all_aliases())
        policy_uuid = UUID(str(policy_id)) if policy_id is not None else None
        module_id, module_version = self._policy_module(policy_uuid)
        effects = {
            "recipient_key": recipient_key,
            "email_hash": email_hash,
            "channel": channel,
        }
        existing = self.session.scalar(
            select(LedgerOneShot.id)
            .where(
                LedgerOneShot.tenant_id == self.tenant_id,
                LedgerOneShot.state.in_(("claimed", "consumed")),
                LedgerOneShot.recipient_key.in_(class_keys),
            )
            .limit(1)
        )
        if existing is not None:
            self.add_compliance_event(
                event_type="one_shot.claim_refused",
                decision="held",
                reason_code="one_shot_used",
                message_id=message_id,
                policy_id=policy_uuid,
                module_id=module_id,
                module_version=module_version,
                effects_json=effects,
            )
            return None
        stmt = (
            pg_insert(LedgerOneShot)
            .values(
                id=uuid4(),
                tenant_id=self.tenant_id,
                recipient_key=recipient_key,
                email_hash=email_hash,
                channel=channel,
                sending_domain=sending_domain,
                policy_id=policy_uuid,
                message_id=UUID(str(message_id)),
                state="claimed",
            )
            .on_conflict_do_nothing(
                index_elements=["tenant_id", "recipient_key"],
                index_where=text("state IN ('claimed', 'consumed')"),
            )
            .returning(LedgerOneShot.id)
        )
        row_id = self.session.execute(stmt).scalar_one_or_none()
        if row_id is None:
            self.add_compliance_event(
                event_type="one_shot.claim_refused",
                decision="held",
                reason_code="one_shot_used",
                message_id=message_id,
                policy_id=policy_uuid,
                module_id=module_id,
                module_version=module_version,
                effects_json=effects,
            )
            return None
        self.add_compliance_event(
            event_type="one_shot.claimed",
            decision="allowed",
            message_id=message_id,
            policy_id=policy_uuid,
            module_id=module_id,
            module_version=module_version,
            effects_json=effects,
        )
        return UUID(str(row_id))

    def consume_one_shot(
        self,
        one_shot_id: UUID | str,
        *,
        outcome: str,
        hold: dict[str, Any] | None = None,
    ) -> UUID | None:
        """Move claimed -> consumed; optionally create the send hold in the same transaction."""
        if outcome not in ("provider_accepted", "possibly_sent"):
            raise ValueError("consumed_outcome must be provider_accepted or possibly_sent")
        claim = self.get(LedgerOneShot, one_shot_id)
        if claim is None:
            raise LookupError("one-shot claim not found for this tenant")
        rowcount = self.update(
            LedgerOneShot,
            one_shot_id,
            state="consumed",
            consumed_outcome=outcome,
            consumed_at=func.now(),
            updated_at=func.now(),
        )
        if rowcount != 1:
            raise LookupError("one-shot claim not found for this tenant")
        module_id, module_version = self._policy_module(claim.policy_id)
        self.add_compliance_event(
            event_type="one_shot.consumed",
            decision="allowed",
            reason_code=outcome,
            message_id=claim.message_id,
            policy_id=claim.policy_id,
            module_id=module_id,
            module_version=module_version,
            effects_json={"one_shot_id": str(claim.id), "outcome": outcome},
        )
        if hold:
            return self.create_send_hold(one_shot_id=one_shot_id, **hold)
        return None

    def release_one_shot(self, one_shot_id: UUID | str, *, reason: str | None = None) -> None:
        """Move claimed -> released only on a persisted definitive failed delivery event.

        The caller's ``reason`` is not evidence and is not stored. A
        ``delivery_events`` row for the claim's message with status ``failed``
        and ``definitive`` true must exist in this tenant; the release reason
        records that event id. A consumed row is terminal and is refused.
        """
        claim = self.get(LedgerOneShot, one_shot_id)
        if claim is None:
            raise LookupError("one-shot claim not found for this tenant")
        if claim.state != "claimed":
            raise ValueError("only a claimed one-shot row can be released")
        event = self.session.scalar(
            select(DeliveryEvent)
            .where(
                DeliveryEvent.tenant_id == self.tenant_id,
                DeliveryEvent.message_id == claim.message_id,
                DeliveryEvent.status == "failed",
                DeliveryEvent.definitive.is_(True),
            )
            .order_by(DeliveryEvent.created_at.desc(), DeliveryEvent.id.desc())
            .limit(1)
        )
        if event is None:
            raise ValueError(
                "release requires a persisted definitive failed delivery event for the message"
            )
        release_reason = f"definitive_failure:{event.id}"
        rowcount = self.update(
            LedgerOneShot,
            one_shot_id,
            state="released",
            released_at=func.now(),
            release_reason=release_reason,
            updated_at=func.now(),
        )
        if rowcount != 1:
            raise LookupError("one-shot claim not found for this tenant")
        module_id, module_version = self._policy_module(claim.policy_id)
        self.add_compliance_event(
            event_type="one_shot.released",
            decision="allowed",
            reason_code="definitive_failure",
            message_id=claim.message_id,
            policy_id=claim.policy_id,
            module_id=module_id,
            module_version=module_version,
            effects_json={
                "release_reason": release_reason,
                "delivery_event_id": str(event.id),
                "note": reason,
            },
        )

    # --- send hold ----------------------------------------------------------
    def create_send_hold(
        self,
        *,
        email: str,
        message_id: UUID | str,
        one_shot_id: UUID | str,
        channel: str,
        policy_id: UUID | str | None = None,
        module_id: str | None = None,
        module_version: str | None = None,
        sending_domain: str | None = None,
        recipient_key: str | None = None,
    ) -> UUID:
        """Create the liftable exact-email hold; idempotent while one is active."""
        normalised = normalise_email(email)
        email_hash = self.cipher.email_hash(normalised)
        key = recipient_key or self.resolve_claim_recipient_key(normalised)
        stmt = (
            pg_insert(LedgerSendHold)
            .values(
                id=uuid4(),
                tenant_id=self.tenant_id,
                email_hash=email_hash,
                recipient_key=key,
                policy_id=UUID(str(policy_id)) if policy_id is not None else None,
                module_id=module_id,
                module_version=module_version,
                channel=channel,
                sending_domain=sending_domain,
                message_id=UUID(str(message_id)),
                one_shot_id=UUID(str(one_shot_id)),
                state="held",
            )
            .on_conflict_do_nothing(
                index_elements=["tenant_id", "email_hash"],
                index_where=text("state = 'held'"),
            )
            .returning(LedgerSendHold.id)
        )
        hold_id = self.session.execute(stmt).scalar_one_or_none()
        created = hold_id is not None
        hold_uuid: UUID | None = UUID(str(hold_id)) if hold_id is not None else None
        if hold_uuid is None:
            existing = self.session.scalar(
                select(LedgerSendHold.id).where(
                    LedgerSendHold.tenant_id == self.tenant_id,
                    LedgerSendHold.email_hash == email_hash,
                    LedgerSendHold.state == "held",
                )
            )
            if existing is None:
                raise LookupError("send hold could not be created")
            hold_uuid = UUID(str(existing))
        self.add_compliance_event(
            event_type="send_hold.created",
            decision="held",
            reason_code="post_send_hold",
            message_id=message_id,
            policy_id=policy_id,
            module_id=module_id,
            module_version=module_version,
            effects_json={
                "email_hash": email_hash,
                "recipient_key": key,
                "one_shot_id": str(one_shot_id),
                "created": created,
            },
        )
        return hold_uuid

    def _reply_alias_matches_hold(
        self, reply_email: str, hold: LedgerSendHold, aliases: Sequence[CompanyAlias]
    ) -> bool:
        """Whether the reply address is a curated (active or historical) alias in the class."""
        domain = email_domain(reply_email)
        by_domain = {alias.domain: alias.canonical_company_key for alias in aliases}
        has_alias = domain in by_domain
        if not has_alias and is_corporate_domain(domain):
            try:
                has_alias = registrable_domain(domain) in by_domain
            except ValueError:
                has_alias = False
        if not has_alias:
            return False
        return hold.recipient_key in self._alias_class_keys(reply_email, aliases)

    def lift_hold_for_reply(
        self,
        *,
        message_id: UUID | str,
        reply_email: str,
        reply_event_id: UUID | str,
        intent: str,
        evidence_ref: str | None = None,
        consent_scope: str | None = None,
        consent_channel: str | None = None,
        wording_version: str | None = None,
        lifted_by: UUID | None = None,
        grant_consent: bool = True,
    ) -> HoldLiftResult:
        """Apply a persisted positive reply event to the active hold for a message.

        The persisted reply event is authoritative: it must exist in this
        tenant, point at the same message, carry the replying email's hash,
        have a positive classified intent and non-empty evidence. Only then can
        a same-address or curated-alias reply lift the hold; any other address
        is left for quarantine with no ledger change.
        """
        reply_event = self.get(ReplyEvent, reply_event_id)
        if reply_event is None:
            raise ValueError("reply event not found for this tenant")
        if reply_event.message_id is None or UUID(str(reply_event.message_id)) != UUID(
            str(message_id)
        ):
            return HoldLiftResult(None, None, False, "message_mismatch")
        normalised = normalise_email(reply_email)
        reply_hash = self.cipher.email_hash(normalised)
        if reply_event.from_email_hash != reply_hash:
            return HoldLiftResult(None, None, False, "from_email_mismatch")
        persisted_intent = reply_event.intent or "unknown"
        if persisted_intent != "positive":
            return HoldLiftResult(None, None, False, f"intent_{persisted_intent}")
        if intent != persisted_intent:
            raise ValueError("intent argument does not match the persisted reply event")
        persisted_evidence = (reply_event.evidence_ref or "").strip()
        if not persisted_evidence:
            raise ValueError("reply event has no evidence_ref")
        if evidence_ref is not None and evidence_ref != persisted_evidence:
            raise ValueError("evidence_ref does not match the persisted reply event")
        evidence = persisted_evidence
        hold = self.session.scalar(
            select(LedgerSendHold).where(
                LedgerSendHold.tenant_id == self.tenant_id,
                LedgerSendHold.message_id == UUID(str(message_id)),
                LedgerSendHold.state == "held",
            )
        )
        if hold is None:
            return HoldLiftResult(None, None, False, "no_active_hold")
        alias_reply = False
        if reply_hash != hold.email_hash:
            if not self._reply_alias_matches_hold(normalised, hold, self._all_aliases()):
                return HoldLiftResult(None, None, True, "reply_address_not_matched")
            alias_reply = True
        updated = self.update(
            LedgerSendHold,
            hold.id,
            state="lifted",
            lifted_at=func.now(),
            lift_reply_event_id=UUID(str(reply_event_id)),
            lift_evidence_ref=evidence,
            lifted_by=lifted_by,
            updated_at=func.now(),
        )
        if updated != 1:
            raise LookupError("send hold could not be lifted")
        consent_id: UUID | None = None
        if grant_consent:
            if not consent_scope:
                raise ValueError("consent_scope is required when granting consent")
            consent_id = self.add_consent(
                email=normalised,
                reply_event_id=reply_event_id,
                evidence_ref=evidence,
                channel=consent_channel or hold.channel,
                scope=consent_scope,
                wording_version=wording_version,
                module_id=hold.module_id,
                module_version=hold.module_version,
                created_by=lifted_by,
            )
        self.add_compliance_event(
            event_type="send_hold.lifted",
            decision="allowed",
            reason_code="positive_reply_alias" if alias_reply else "positive_reply",
            message_id=message_id,
            policy_id=hold.policy_id,
            module_id=hold.module_id,
            module_version=hold.module_version,
            effects_json={
                "email_hash": reply_hash,
                "consent_id": str(consent_id) if consent_id is not None else None,
                "alias_reply": alias_reply,
            },
        )
        return HoldLiftResult(
            hold.id,
            consent_id,
            False,
            "positive_reply_alias" if alias_reply else "positive_reply",
        )

    # --- permanent suppression and consent ---------------------------------
    def add_never_mail(
        self,
        *,
        recipient_scope: str,
        recipient_key: str,
        reason: str,
        channel: str | None = None,
        evidence_ref: str | None = None,
        message_id: UUID | str | None = None,
        reply_event_id: UUID | str | None = None,
        created_by: UUID | None = None,
    ) -> UUID | None:
        """Append one permanent suppression row, ignoring an identical repeat."""
        if recipient_scope not in ("email", "company"):
            raise ValueError("recipient_scope must be email or company")
        if reason not in SUPPRESSION_REASONS:
            raise ValueError(f"unknown suppression reason {reason!r}")
        stmt = (
            pg_insert(LedgerNeverMail)
            .values(
                id=uuid4(),
                tenant_id=self.tenant_id,
                recipient_scope=recipient_scope,
                recipient_key=recipient_key,
                reason=reason,
                channel=channel,
                evidence_ref=evidence_ref,
                message_id=UUID(str(message_id)) if message_id is not None else None,
                reply_event_id=(
                    UUID(str(reply_event_id)) if reply_event_id is not None else None
                ),
                created_by=created_by,
            )
            .on_conflict_do_nothing(
                index_elements=["tenant_id", "recipient_scope", "recipient_key", "reason"]
            )
            .returning(LedgerNeverMail.id)
        )
        row_id = self.session.execute(stmt).scalar_one_or_none()
        self.add_compliance_event(
            event_type="suppression.added",
            decision="denied",
            reason_code=reason,
            message_id=message_id,
            effects_json={
                "recipient_scope": recipient_scope,
                "recipient_key": recipient_key,
                "created": row_id is not None,
            },
        )
        return UUID(str(row_id)) if row_id is not None else None

    def record_suppression(
        self,
        *,
        email: str,
        reason: str,
        recipient_scope: str | None = None,
        channel: str | None = None,
        evidence_ref: str | None = None,
        message_id: UUID | str | None = None,
        reply_event_id: UUID | str | None = None,
        created_by: UUID | None = None,
    ) -> list[UUID]:
        """Record the rows an opt-out, negative reply, bounce or complaint creates.

        Opt-out and negative replies write the email-scoped row plus, for a
        corporate address, the company-scoped row. A hard bounce is email-only.
        A complaint is company-scoped for a corporate address and email-scoped
        for free-mail. A free-mail address never gets a redundant company row.
        An explicit ``recipient_scope`` of ``email`` or ``company`` limits the
        write to that scope; ``company`` on a free-mail address writes nothing.
        """
        if reason not in SUPPRESSION_REASONS:
            raise ValueError(f"unknown suppression reason {reason!r}")
        if recipient_scope not in (None, "email", "company"):
            raise ValueError("recipient_scope must be email or company")
        normalised = normalise_email(email)
        email_hash = self.cipher.email_hash(normalised)
        email_key = f"e:{email_hash}"
        company_key = self.resolve_claim_recipient_key(normalised)
        corporate = not company_key.startswith("e:")

        rows: list[tuple[str, str]] = []
        if recipient_scope == "email":
            rows.append(("email", email_key))
        elif recipient_scope == "company":
            if corporate:
                rows.append(("company", company_key))
        elif reason in ("opt_out", "negative_reply"):
            rows.append(("email", email_key))
            if corporate:
                rows.append(("company", company_key))
        elif reason == "hard_bounce":
            rows.append(("email", email_key))
        elif reason == "complaint":
            rows.append(("company", company_key) if corporate else ("email", email_key))
        else:
            rows.append(("email", email_key))

        created: list[UUID] = []
        for scope, key in rows:
            row_id = self.add_never_mail(
                recipient_scope=scope,
                recipient_key=key,
                reason=reason,
                channel=channel,
                evidence_ref=evidence_ref,
                message_id=message_id,
                reply_event_id=reply_event_id,
                created_by=created_by,
            )
            if row_id is not None:
                created.append(row_id)
        return created

    def record_opt_out_by_keys(
        self,
        *,
        email_hash: str,
        recipient_key: str,
        evidence_ref: str | None = None,
        message_id: UUID | str | None = None,
    ) -> list[UUID]:
        """Append permanent opt-out rows from opaque key material (no plaintext email)."""
        created = []
        rows = [("email", f"e:{email_hash}")]
        if recipient_key and not recipient_key.startswith("e:"):
            rows.append(("company", recipient_key))
        for scope, key in rows:
            row_id = self.add_never_mail(
                recipient_scope=scope, recipient_key=key, reason="opt_out",
                channel="email", evidence_ref=evidence_ref, message_id=message_id,
            )
            if row_id is not None:
                created.append(row_id)
        return created

    def add_consent(
        self,
        *,
        email: str,
        reply_event_id: UUID | str,
        evidence_ref: str | None = None,
        channel: str,
        scope: str,
        granted_at: datetime | None = None,
        recipient_key: str | None = None,
        wording_version: str | None = None,
        module_id: str | None = None,
        module_version: str | None = None,
        created_by: UUID | None = None,
    ) -> UUID:
        """Append consent only for a persisted positive reply event with evidence.

        The reply event must exist in this tenant, carry the replying email's
        hash, have positive intent and non-empty evidence. One consent per
        reply event; a repeated call appends event history and returns the
        same consent id.
        """
        if not scope:
            raise ValueError("consent scope must not be empty")
        normalised = normalise_email(email)
        email_hash = self.cipher.email_hash(normalised)
        reply_event = self.get(ReplyEvent, reply_event_id)
        if reply_event is None:
            raise ValueError("reply event not found for this tenant")
        if reply_event.intent != "positive":
            raise ValueError("consent requires a persisted positive reply event")
        if reply_event.from_email_hash != email_hash:
            raise ValueError("consent email does not match the reply event")
        persisted_evidence = (reply_event.evidence_ref or "").strip()
        if not persisted_evidence:
            raise ValueError("reply event has no evidence_ref")
        if evidence_ref is not None and evidence_ref != persisted_evidence:
            raise ValueError("evidence_ref does not match the persisted reply event")
        evidence = persisted_evidence
        key = recipient_key or self.resolve_claim_recipient_key(normalised)
        stmt = (
            pg_insert(LedgerConsent)
            .values(
                id=uuid4(),
                tenant_id=self.tenant_id,
                email_hash=email_hash,
                recipient_key=key,
                channel=channel,
                scope=scope,
                granted_at=granted_at or func.now(),
                reply_event_id=UUID(str(reply_event_id)),
                evidence_ref=evidence,
                wording_version=wording_version,
                module_id=module_id,
                module_version=module_version,
                created_by=created_by,
            )
            .on_conflict_do_nothing(index_elements=["tenant_id", "reply_event_id"])
            .returning(LedgerConsent.id)
        )
        consent_id = self.session.execute(stmt).scalar_one_or_none()
        created = consent_id is not None
        if consent_id is None:
            consent_id = self.session.scalar(
                select(LedgerConsent.id).where(
                    LedgerConsent.tenant_id == self.tenant_id,
                    LedgerConsent.reply_event_id == UUID(str(reply_event_id)),
                )
            )
        if consent_id is None:
            raise LookupError("consent row could not be created")
        consent_uuid = UUID(str(consent_id))
        self.add_compliance_event(
            event_type="consent.granted",
            decision="allowed",
            message_id=reply_event.message_id,
            module_id=module_id,
            module_version=module_version,
            effects_json={
                "email_hash": email_hash,
                "reply_event_id": str(reply_event_id),
                "scope": scope,
                "channel": channel,
                "created": created,
            },
        )
        return consent_uuid

    # --- sticky marks -------------------------------------------------------
    def add_mark(
        self,
        *,
        recipient_key: str,
        recipient_scope: str,
        mark: str,
        source_list_id: UUID | str | None = None,
        actor_type: str | None = None,
        actor_id: UUID | None = None,
        evidence_ref: str | None = None,
    ) -> UUID | None:
        """Append one sticky mark; an identical mark is ignored."""
        if recipient_scope not in ("company", "email"):
            raise ValueError("recipient_scope must be company or email")
        stmt = (
            pg_insert(LedgerMark)
            .values(
                id=uuid4(),
                tenant_id=self.tenant_id,
                recipient_key=recipient_key,
                recipient_scope=recipient_scope,
                mark=mark,
                source_list_id=(
                    UUID(str(source_list_id)) if source_list_id is not None else None
                ),
                actor_type=actor_type,
                actor_id=actor_id,
                evidence_ref=evidence_ref,
            )
            .on_conflict_do_nothing(
                index_elements=["tenant_id", "recipient_key", "mark"]
            )
            .returning(LedgerMark.id)
        )
        row_id = self.session.execute(stmt).scalar_one_or_none()
        self.add_compliance_event(
            event_type="mark.added",
            decision="allowed",
            effects_json={
                "recipient_key": recipient_key,
                "recipient_scope": recipient_scope,
                "mark": mark,
                "created": row_id is not None,
            },
        )
        return UUID(str(row_id)) if row_id is not None else None

    def _mark_contact(
        self,
        contact: Contact,
        *,
        mark: str,
        source_list_id: UUID | None,
        actor_type: str | None,
        actor_id: UUID | None,
        evidence_ref: str | None,
    ) -> int:
        """Write the email mark and, for a corporate address, the company mark."""
        rows = [(f"e:{contact.email_hash}", "email")]
        if not contact.company_key.startswith("e:"):
            rows.append((contact.company_key, "company"))
        written = 0
        for key, scope in rows:
            if (
                self.add_mark(
                    recipient_key=key,
                    recipient_scope=scope,
                    mark=mark,
                    source_list_id=source_list_id,
                    actor_type=actor_type,
                    actor_id=actor_id,
                    evidence_ref=evidence_ref,
                )
                is not None
            ):
                written += 1
        return written

    def attach_policy(
        self,
        list_id: UUID | str,
        policy_id: UUID | str,
        *,
        actor_type: str = "system",
        actor_id: UUID | None = None,
        ip: str | None = None,
        user_agent: str | None = None,
    ) -> int:
        """Attach or upgrade a list's policy, marking every existing member.

        A downgrade to a less strict policy is refused. The policy row's stored
        ``sticky_mark`` is authoritative: when it is set, the mark is written
        for all existing list members in this transaction, not only future
        additions. Returns the number of new mark rows written.
        """
        list_row = self.get(List, list_id)
        if list_row is None:
            raise LookupError("list not found for this tenant")
        policy = self.get(CompliancePolicy, policy_id)
        if policy is None:
            raise LookupError("policy not found for this tenant")
        previous_policy_id = list_row.policy_id
        if previous_policy_id is not None and previous_policy_id != policy.id:
            previous = self.get(CompliancePolicy, previous_policy_id)
            if previous is not None and policy.strictness < previous.strictness:
                raise PolicyDowngradeError("policy downgrade refused")
        written = 0
        mark = policy.sticky_mark
        if mark:
            members = self.session.scalars(
                select(Contact)
                .join(
                    ListMembership,
                    and_(
                        ListMembership.tenant_id == Contact.tenant_id,
                        ListMembership.contact_id == Contact.id,
                    ),
                )
                .where(
                    ListMembership.tenant_id == self.tenant_id,
                    ListMembership.list_id == UUID(str(list_id)),
                )
            ).all()
            for contact in members:
                written += self._mark_contact(
                    contact,
                    mark=mark,
                    source_list_id=UUID(str(list_id)),
                    actor_type=actor_type,
                    actor_id=actor_id,
                    evidence_ref=f"policy:{policy.id}",
                )
        updated = self.update(
            List, list_id, policy_id=policy.id, updated_at=func.now()
        )
        if updated != 1:
            raise LookupError("list not found for this tenant")
        write_audit(
            self.session,
            tenant_id=self.tenant_id,
            actor_type=actor_type,
            actor_id=str(actor_id) if actor_id is not None else None,
            action="list.policy_attach",
            target_type="list",
            target_id=str(list_id),
            before={"policy_id": str(previous_policy_id) if previous_policy_id else None},
            after={
                "policy_id": str(policy.id),
                "strictness": policy.strictness,
                "mark": mark,
            },
            ip=ip,
            user_agent=user_agent,
        )
        self.add_compliance_event(
            event_type="policy.attached",
            decision="allowed",
            module_id=policy.module_id,
            module_version=policy.module_version,
            effects_json={
                "list_id": str(list_id),
                "policy_id": str(policy.id),
                "strictness": policy.strictness,
                "mark": mark,
                "marks_written": written,
            },
        )
        return written

    # --- ledger lookups used by the G1 tests and the future engine ---------
    def has_active_hold(self, email: str) -> bool:
        """Whether the exact email currently has a held post-send hold."""
        email_hash = self.cipher.email_hash(email)
        return (
            self.session.scalar(
                select(LedgerSendHold.id)
                .where(
                    LedgerSendHold.tenant_id == self.tenant_id,
                    LedgerSendHold.email_hash == email_hash,
                    LedgerSendHold.state == "held",
                )
                .limit(1)
            )
            is not None
        )

    def has_permanent_suppression(self, email: str, *, reason: str | None = None) -> bool:
        """Whether a permanent suppression matches the email or its company class."""
        normalised = normalise_email(email)
        email_hash = self.cipher.email_hash(normalised)
        email_key = f"e:{email_hash}"
        lookup_keys = self._lookup_keys(normalised, self._all_aliases())
        company_keys = lookup_keys - {email_key}
        conditions = [
            and_(
                LedgerNeverMail.recipient_scope == "email",
                LedgerNeverMail.recipient_key == email_key,
            )
        ]
        if company_keys:
            conditions.append(
                and_(
                    LedgerNeverMail.recipient_scope == "company",
                    LedgerNeverMail.recipient_key.in_(company_keys),
                )
            )
        stmt = select(LedgerNeverMail.id).where(
            LedgerNeverMail.tenant_id == self.tenant_id, or_(*conditions)
        )
        if reason is not None:
            stmt = stmt.where(LedgerNeverMail.reason == reason)
        return self.session.scalar(stmt.limit(1)) is not None

    def has_valid_consent(
        self, email: str, *, channel: str, scope: str | None = None
    ) -> bool:
        """Consent gate: exact-email consent with no suppression and no active hold."""
        if self.has_permanent_suppression(email) or self.has_active_hold(email):
            return False
        email_hash = self.cipher.email_hash(email)
        stmt = select(LedgerConsent.id).where(
            LedgerConsent.tenant_id == self.tenant_id,
            LedgerConsent.email_hash == email_hash,
            LedgerConsent.channel == channel,
        )
        if scope is not None:
            stmt = stmt.where(LedgerConsent.scope == scope)
        return self.session.scalar(stmt.limit(1)) is not None

    def has_mark(self, email: str, mark: str) -> bool:
        """Whether a sticky mark matches the email key or any company-class key."""
        normalised = normalise_email(email)
        keys = self._lookup_keys(normalised, self._all_aliases())
        return (
            self.session.scalar(
                select(LedgerMark.id)
                .where(
                    LedgerMark.tenant_id == self.tenant_id,
                    LedgerMark.mark == mark,
                    LedgerMark.recipient_key.in_(keys),
                )
                .limit(1)
            )
            is not None
        )


def tenant_repository(
    session: Session,
    tenant_id: UUID | str,
    *,
    cipher: FieldCipher | None = None,
) -> TenantScopedRepository:
    """Build a repository bound to the session and one tenant."""
    return TenantScopedRepository(session, tenant_id, cipher=cipher)
