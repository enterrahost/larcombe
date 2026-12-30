"""Pure G3 helpers: validation, policy config schemas, pagination and CSV import.

Nothing in this module touches the database; the routes in ``app.py`` combine
these helpers with the tenant-scoped repository so the same validation rules
apply to JSON, HTML forms and CSV rows.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from larcombe_core.compliance.schema import validate_policy_schema
from larcombe_core.crypto import normalise_email

PAGE_SIZE_LISTS = 25
PAGE_SIZE_CONTACTS = 50
PAGE_SIZE_MEMBERS = 50
PAGE_SIZE_POLICIES = 25

MAX_NAME_LENGTH = 200
MAX_EMAIL_LENGTH = 254
MAX_CONTACT_FIELD_LENGTH = 200
MAX_IMPORT_BYTES = 10 * 1024 * 1024
MAX_IMPORT_ROWS = 10_000
MAX_IMPORT_REQUEST_BYTES = 12 * 1024 * 1024
IMPORT_DISPLAY_ROWS = 2000
IMPORT_HEADERS = ("email", "first_name", "last_name", "company", "country")

NOTICES = frozenset(
    {
        "created",
        "updated",
        "deleted",
        "renamed",
        "policy_changed",
        "member_added",
        "member_removed",
        "policy_disabled",
        "already_member",
    }
)


def safe_notice(value: object) -> str | None:
    """Return a notice code only when it is on the ADR allowlist."""
    if isinstance(value, str) and value in NOTICES:
        return value
    return None


def config_hash(config: Mapping[str, Any]) -> str:
    """SHA-256 of canonical sorted-key JSON; used in audit snapshots, never config values."""
    canonical = json.dumps(
        dict(config), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def validate_name(value: object) -> tuple[str | None, list[str]]:
    """Validate a list/policy name: trimmed, non-empty, at most 200 characters."""
    if not isinstance(value, str):
        return None, ["name"]
    trimmed = value.strip()
    if not trimmed or len(trimmed) > MAX_NAME_LENGTH:
        return None, ["name"]
    return trimmed, []


def validate_email(value: object) -> str | None:
    """Return the normalised email when valid, else None.

    Rules: trimmed/lowercased, max 254 characters, exactly one ``@`` with a
    non-empty local part and domain, and no whitespace.
    """
    if not isinstance(value, str):
        return None
    normalised = normalise_email(value)
    if not normalised or len(normalised) > MAX_EMAIL_LENGTH:
        return None
    if any(ch.isspace() for ch in normalised):
        return None
    if normalised.count("@") != 1:
        return None
    local, domain = normalised.split("@", 1)
    if not local or not domain:
        return None
    return normalised


def _optional_text(value: object, max_length: int) -> tuple[str | None, bool]:
    """Trim an optional text field; return (value, ok). Empty becomes None."""
    if value is None:
        return None, True
    if not isinstance(value, str):
        return None, False
    trimmed = value.strip()
    if not trimmed:
        return None, True
    if len(trimmed) > max_length:
        return None, False
    return trimmed, True


def normalise_contact_fields(
    *,
    first_name: object = None,
    last_name: object = None,
    company: object = None,
    country: object = None,
) -> tuple[dict[str, str | None], list[str]]:
    """Validate/trim the non-email contact fields; country becomes uppercase."""
    fields: dict[str, str | None] = {}
    errors: list[str] = []
    for name, value in (
        ("first_name", first_name),
        ("last_name", last_name),
        ("company", company),
    ):
        cleaned, ok = _optional_text(value, MAX_CONTACT_FIELD_LENGTH)
        if not ok:
            errors.append(name)
        fields[name] = cleaned
    country_clean, country_ok = _optional_text(country, 2)
    if not country_ok or (
        country_clean is not None
        and (
            len(country_clean) != 2
            or any(not ("a" <= ch <= "z" or "A" <= ch <= "Z") for ch in country_clean)
        )
    ):
        errors.append("country")
        fields["country"] = None
    else:
        fields["country"] = country_clean.upper() if country_clean else None
    return fields, errors


def validate_policy_config(
    schema: Mapping[str, Any], raw: object
) -> tuple[dict[str, str], list[str]]:
    """Validate and normalise a policy config against the supported schema subset.

    Returns ``(normalised_config, fields)``. Unknown keys, non-string values,
    missing required values and over-length values are rejected. Strings are
    trimmed; empty optional values are omitted from the stored config.
    """
    validate_policy_schema(schema)
    properties = schema["properties"]
    required = set(schema.get("required", []))
    if not isinstance(raw, Mapping):
        return {}, ["config"]
    errors: list[str] = []
    normalised: dict[str, str] = {}
    for key in properties:
        if key not in raw:
            if key in required:
                errors.append(key)
            continue
        value = raw[key]
        if not isinstance(value, str):
            errors.append(key)
            continue
        trimmed = value.strip()
        if not trimmed:
            if key in required:
                errors.append(key)
            continue
        max_length = properties[key].get("maxLength")
        if max_length is not None and len(trimmed) > max_length:
            errors.append(key)
            continue
        normalised[key] = trimmed
    for key in raw:
        if key not in properties and key not in errors:
            errors.append(str(key))
    return normalised, errors


def policy_form_config(schema: Mapping[str, Any], payload: Mapping[str, Any]) -> dict[str, Any]:
    """Build the raw config mapping from ``config_<key>`` HTML form fields."""
    config: dict[str, Any] = {}
    for key in schema.get("properties", {}):
        field = f"config_{key}"
        if field in payload:
            config[key] = payload[field]
    return config


def clamp_pagination(page_param: object, total: int, size: int) -> dict[str, int]:
    """Return page/pages/total/offset/limit with invalid pages clamped to a valid page."""
    try:
        requested = int(str(page_param)) if page_param is not None else 1
    except (TypeError, ValueError):
        requested = 1
    if requested < 1:
        requested = 1
    pages = max(1, (max(0, total) + size - 1) // size)
    page = min(requested, pages)
    return {
        "page": page,
        "pages": pages,
        "total": max(0, total),
        "offset": (page - 1) * size,
        "limit": size,
    }


class ImportFileError(Exception):
    """A file-level CSV import failure with its refusal code and HTTP status."""

    def __init__(self, code: str, *, status_code: int = 422) -> None:
        super().__init__(code)
        self.code = code
        self.status_code = status_code


@dataclass(frozen=True)
class RawImportRow:
    """One non-blank data record after the header, before row-level validation."""

    row: int
    email: str
    values: dict[str, str] | None


@dataclass(frozen=True)
class ValidImportRow:
    """A row that passed malformed/email/length/country validation."""

    row: int
    email: str
    first_name: str | None
    last_name: str | None
    company: str | None
    country: str | None


def _header(record: list[str]) -> list[str]:
    names = [cell.strip().lower() for cell in record]
    if not names or any(not name for name in names):
        raise ImportFileError("invalid_header")
    if len(set(names)) != len(names):
        raise ImportFileError("invalid_header")
    if any(name not in IMPORT_HEADERS for name in names):
        raise ImportFileError("invalid_header")
    if "email" not in names:
        raise ImportFileError("invalid_header")
    return names


def parse_import_csv(data: bytes) -> list[RawImportRow]:
    """Decode and structurally parse an import file.

    File-level failures raise ``ImportFileError``; successful parsing returns
    every non-blank data record (at most ``MAX_IMPORT_ROWS``). Rows with the
    wrong column count are returned with ``values=None`` so they can be
    reported individually as ``malformed_row``.
    """
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ImportFileError("invalid_encoding") from None
    reader = csv.reader(io.StringIO(text, newline=""))
    header: list[str] | None = None
    rows: list[RawImportRow] = []
    try:
        for record in reader:
            if not any(cell.strip() for cell in record):
                continue
            if header is None:
                header = _header(record)
                continue
            count = len(rows) + 1
            if count > MAX_IMPORT_ROWS:
                raise ImportFileError("too_many_rows")
            assert header is not None
            email_index = header.index("email")
            email_raw = record[email_index] if email_index < len(record) else ""
            if len(record) != len(header):
                rows.append(
                    RawImportRow(
                        row=count, email=normalise_email(email_raw), values=None
                    )
                )
                continue
            rows.append(
                RawImportRow(
                    row=count,
                    email=normalise_email(email_raw),
                    values={name: record[i] for i, name in enumerate(header)},
                )
            )
    except csv.Error:
        raise ImportFileError("invalid_csv") from None
    if header is None:
        raise ImportFileError("invalid_header")
    return rows


def display_import_rows(
    report_rows: list[dict[str, Any]], *, limit: int = IMPORT_DISPLAY_ROWS
) -> list[dict[str, Any]]:
    """Return the HTML report rows, bounded to ``limit`` with attention first.

    JSON responses always keep the full report. For HTML, rows above ``limit``
    show all non-accepted rows first (in original order, up to ``limit``),
    then accepted rows in original order to fill the remaining slots. At or
    below ``limit`` the original order is returned unchanged.
    """
    if len(report_rows) <= limit:
        return list(report_rows)
    non_accepted = [
        row for row in report_rows if row.get("status") != "accepted"
    ]
    shown = non_accepted[:limit]
    remaining = limit - len(shown)
    if remaining > 0:
        shown.extend(
            row for row in report_rows if row.get("status") == "accepted"
        )
        shown = shown[:limit]
    return shown


def validate_import_row(
    raw: RawImportRow,
) -> tuple[ValidImportRow | None, str | None, str]:
    """Apply the ADR row validation order; return (valid_row, reason, report_email)."""
    if raw.values is None:
        return None, "malformed_row", raw.email
    email_value = raw.values.get("email", "")
    normalised = normalise_email(email_value)
    email = validate_email(email_value)
    if email is None:
        return None, "invalid_email", normalised
    fields, country_errors = normalise_contact_fields(
        first_name=raw.values.get("first_name"),
        last_name=raw.values.get("last_name"),
        company=raw.values.get("company"),
        country=raw.values.get("country"),
    )
    if country_errors:
        if any(name in country_errors for name in ("first_name", "last_name", "company")):
            return None, "field_too_long", email
        return None, "invalid_country", email
    return (
        ValidImportRow(
            row=raw.row,
            email=email,
            first_name=fields["first_name"],
            last_name=fields["last_name"],
            company=fields["company"],
            country=fields["country"],
        ),
        None,
        email,
    )
