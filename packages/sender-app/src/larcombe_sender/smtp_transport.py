"""SMTP submission and doctor probes for ``larcombe-sender``.

The send path uses ``mail``/``rcpt``/``data`` explicitly so the acceptance
boundary is visible: anything failing before ``data`` is a definite
pre-acceptance refusal, an explicit non-2xx reply to ``data`` is a definite
refusal, and any timeout/disconnect/exception once ``data`` has begun is
ambiguous and must never be retried by the Sender App.

The doctor probe only connects, greets, negotiates TLS, authenticates,
NOOPs and QUITs; it never issues MAIL, RCPT or DATA.
"""

from __future__ import annotations

import smtplib
import ssl
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Any

from .config import ProviderConfig
from .redaction import sanitize_error

SmtpFactory = Callable[[str, int, float, str, ssl.SSLContext], Any]


@dataclass(frozen=True)
class SendResult:
    """Classified outcome of one SMTP send attempt."""

    status: str  # "sent" | "failed"
    definitive: bool
    provider_message_id: str | None = None
    error_code: str | None = None
    error: str | None = None


@dataclass(frozen=True)
class SmtpStep:
    """One redacted doctor probe step."""

    name: str
    ok: bool
    detail: str = ""


class _SmtpRejected(Exception):
    """Internal: an explicit non-2xx reply to MAIL/RCPT."""

    def __init__(self, error_code: str, code: int, response: object) -> None:
        super().__init__(error_code)
        self.error_code = error_code
        self.code = code
        self.response = response


def _tls_context() -> ssl.SSLContext:
    """Return a verifying client TLS context (never disabled)."""
    return ssl.create_default_context()


def default_smtp_factory(
    host: str, port: int, timeout: float, transport: str, tls_context: ssl.SSLContext
) -> Any:
    """Create the stdlib SMTP client for the configured transport."""
    if transport == "implicit_tls":
        return smtplib.SMTP_SSL(host, port, timeout=timeout, context=tls_context)
    return smtplib.SMTP(host, port, timeout=timeout)


def _reply_code(result: object) -> int:
    """Extract the SMTP reply code from a fake/real ``(code, message)`` tuple."""
    if isinstance(result, tuple) and result and isinstance(result[0], int):
        return result[0]
    return 250


def _reply_text(code: int, response: object) -> str:
    if isinstance(response, bytes):
        text = response.decode("utf-8", errors="replace")
    else:
        text = str(response)
    return f"{code} {text}"


def _one_line_secrets(password: str | None) -> tuple[str, ...]:
    return (password,) if password else ()


def _classify_setup_exception(exc: BaseException) -> str:
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return "smtp_auth_failed"
    if isinstance(exc, smtplib.SMTPNotSupportedError):
        return "smtp_starttls_failed"
    if isinstance(exc, smtplib.SMTPHeloError):
        return "smtp_ehlo_failed"
    if isinstance(exc, smtplib.SMTPConnectError):
        return "smtp_connect_failed"
    if isinstance(exc, (ssl.SSLError, ssl.CertificateError)):
        return "smtp_tls_failed"
    if isinstance(exc, (TimeoutError, OSError, smtplib.SMTPException)):
        return "smtp_connect_failed"
    return "smtp_connect_failed"


def _failed(error_code: str, exc: object, secrets: Sequence[str]) -> SendResult:
    return SendResult(
        status="failed",
        definitive=True,
        error_code=error_code,
        error=sanitize_error(exc, secrets) or error_code,
    )


def _ambiguous(
    error_code: str, exc: object, secrets: Sequence[str], message_id: str | None = None
) -> SendResult:
    # The Message-ID is known even when the 250 reply was lost; it is reported
    # so a later reply can still be matched to this possibly-sent message.
    return SendResult(
        status="failed",
        definitive=False,
        provider_message_id=message_id,
        error_code=error_code,
        error=sanitize_error(exc, secrets) or error_code,
    )


def send_via_smtp(
    provider: ProviderConfig,
    message: EmailMessage,
    *,
    message_id: str,
    password: str | None = None,
    smtp_factory: SmtpFactory | None = None,
) -> SendResult:
    """Send one already-built message and classify the outcome.

    ``message_id`` is the generated Message-ID reported as
    ``provider_message_id`` on acceptance or ambiguity. Returns a
    ``SendResult`` and never raises for SMTP-layer failures.
    """
    factory = smtp_factory or default_smtp_factory
    secrets = _one_line_secrets(password)
    context: ssl.SSLContext | None = None
    client: Any = None
    connected = False
    try:
        context = _tls_context()
        client = factory(
            provider.host, provider.port, provider.timeout_seconds, provider.transport, context
        )
        connected = True
        # Greeting: definite pre-acceptance failures.
        try:
            code = _reply_code(client.ehlo())
            if code // 100 != 2:
                raise smtplib.SMTPHeloError(code, "EHLO was not accepted")
            if provider.transport == "starttls":
                if not getattr(client, "has_extn", lambda _name: True)("starttls"):
                    raise smtplib.SMTPNotSupportedError("STARTTLS is not offered")
                client.starttls(context=context)
                code = _reply_code(client.ehlo())
                if code // 100 != 2:
                    raise smtplib.SMTPHeloError(code, "EHLO after STARTTLS was not accepted")
            if provider.username:
                client.login(provider.username, password or "")
        except _SmtpRejected as exc:
            return _failed(exc.error_code, _reply_text(exc.code, exc.response), secrets)
        except (smtplib.SMTPException, ssl.SSLError, OSError) as exc:
            return _failed(_classify_setup_exception(exc), exc, secrets)

        # MAIL/RCPT: no message content has been transmitted, so any refusal
        # or connection failure here is a definite pre-acceptance failure.
        try:
            code = _reply_code(client.mail(_envelope_from(message)))
            if code != 250:
                raise _SmtpRejected("smtp_sender_rejected", code, "")
            recipient = _envelope_to(message)
            code = _reply_code(client.rcpt(recipient))
            if code not in (250, 251):
                raise _SmtpRejected("smtp_recipient_rejected", code, "")
        except _SmtpRejected as exc:
            return _failed(exc.error_code, _reply_text(exc.code, exc.response), secrets)
        except smtplib.SMTPSenderRefused as exc:
            return _failed(
                "smtp_sender_rejected", _reply_text(exc.smtp_code, exc.smtp_error), secrets
            )
        except smtplib.SMTPRecipientsRefused as exc:
            return _failed("smtp_recipient_rejected", exc, secrets)
        except (smtplib.SMTPException, ssl.SSLError, OSError) as exc:
            return _failed("smtp_error_before_data", exc, secrets)

        # DATA boundary: acceptance, definite explicit refusal, or ambiguity.
        try:
            payload = message.as_bytes()
            code = _reply_code(client.data(payload))
            if code // 100 != 2:
                raise smtplib.SMTPDataError(code, "DATA was not accepted")
            return SendResult(
                status="sent",
                definitive=True,
                provider_message_id=message_id,
            )
        except (smtplib.SMTPDataError, smtplib.SMTPResponseException) as exc:
            smtp_code = getattr(exc, "smtp_code", 0) or 0
            if 400 <= smtp_code < 500:
                error_code = "smtp_4xx"
            elif 500 <= smtp_code < 600:
                error_code = "smtp_5xx"
            else:
                error_code = "smtp_data_rejected"
            reply = getattr(exc, "smtp_error", str(exc))
            return _failed(error_code, _reply_text(smtp_code, reply), secrets)
        except (TimeoutError, smtplib.SMTPServerDisconnected, ConnectionError, ssl.SSLError) as exc:
            if isinstance(exc, TimeoutError):
                error_code = "timeout_after_data"
            elif isinstance(exc, smtplib.SMTPServerDisconnected):
                error_code = "disconnect_after_data"
            elif isinstance(exc, ssl.SSLError):
                error_code = "tls_error_after_data"
            else:
                error_code = "disconnect_after_data"
            return _ambiguous(error_code, exc, secrets, message_id)
        except Exception as exc:  # noqa: BLE001 - any post-DATA failure is ambiguous
            return _ambiguous("ambiguous_after_data", exc, secrets, message_id)
    except Exception as exc:  # noqa: BLE001 - factory/connect failures are definite
        return _failed(_classify_setup_exception(exc), exc, secrets)
    finally:
        if connected and client is not None:
            try:
                client.quit()
            except Exception:  # noqa: BLE001 - best-effort close
                pass


def _envelope_from(message: EmailMessage) -> str:
    """Return the bare From addr-spec from a built message."""
    from email.utils import parseaddr

    _display, address = parseaddr(str(message["From"]))
    return address


def _envelope_to(message: EmailMessage) -> str:
    """Return the bare To addr-spec from a built message."""
    from email.utils import parseaddr

    _display, address = parseaddr(str(message["To"]))
    return address


# ---------------------------------------------------------------------------
# Doctor probe
# ---------------------------------------------------------------------------


def check_smtp(
    provider: ProviderConfig,
    *,
    password: str | None = None,
    smtp_factory: SmtpFactory | None = None,
) -> list[SmtpStep]:
    """Run read-only SMTP probes without MAIL/RCPT/DATA.

    Steps: connect, EHLO, optional STARTTLS + EHLO, optional AUTH, NOOP, QUIT.
    Never sends a message; failures are redacted.
    """
    factory = smtp_factory or default_smtp_factory
    secrets = _one_line_secrets(password)
    steps: list[SmtpStep] = []
    client: Any = None
    context: ssl.SSLContext | None = None
    try:
        context = _tls_context()
        client = factory(
            provider.host, provider.port, provider.timeout_seconds, provider.transport, context
        )
    except Exception as exc:  # noqa: BLE001 - report, never crash doctor
        steps.append(
            SmtpStep("smtp.connect", False, sanitize_error(exc, secrets) or "connection failed")
        )
        return steps
    steps.append(
        SmtpStep(
            "smtp.connect",
            True,
            f"connected to {provider.host}:{provider.port} ({provider.transport})",
        )
    )
    failed = False
    active = "smtp.ehlo"
    try:
        code = _reply_code(client.ehlo())
        if code // 100 == 2:
            steps.append(SmtpStep("smtp.ehlo", True, "EHLO accepted"))
        else:
            steps.append(SmtpStep("smtp.ehlo", False, f"EHLO returned {code}"))
            failed = True
        if not failed and provider.transport == "starttls":
            active = "smtp.starttls"
            if not getattr(client, "has_extn", lambda _name: True)("starttls"):
                steps.append(SmtpStep("smtp.starttls", False, "STARTTLS is not offered"))
                failed = True
            else:
                client.starttls(context=context)
                code = _reply_code(client.ehlo())
                if code // 100 == 2:
                    steps.append(SmtpStep("smtp.starttls", True, "STARTTLS negotiated"))
                else:
                    steps.append(
                        SmtpStep("smtp.starttls", False, f"EHLO after STARTTLS returned {code}")
                    )
                    failed = True
        if not failed and provider.username:
            active = "smtp.login"
            client.login(provider.username, password or "")
            steps.append(SmtpStep("smtp.login", True, "authentication accepted"))
        if not failed:
            active = "smtp.noop"
            client.noop()
            steps.append(SmtpStep("smtp.noop", True, "NOOP accepted"))
    except Exception as exc:  # noqa: BLE001 - report, never crash doctor
        steps.append(SmtpStep(active, False, sanitize_error(exc, secrets) or "probe failed"))
        failed = True
    finally:
        try:
            client.quit()
            steps.append(SmtpStep("smtp.quit", True, "QUIT accepted"))
        except Exception as exc:  # noqa: BLE001 - report close failure unless an earlier step failed
            if not failed:
                steps.append(
                    SmtpStep("smtp.quit", False, sanitize_error(exc, secrets) or "QUIT failed")
                )
    return steps
