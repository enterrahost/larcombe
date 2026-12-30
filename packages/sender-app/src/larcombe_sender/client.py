"""Minimal HTTPS client for the control-plane worker API.

Endpoints used: ``GET /api/v1/outbox/next``, ``POST /api/v1/delivery``,
``POST /api/v1/replies`` and ``POST /api/v1/whoami``. The bearer token is
sent only in the Authorization header; redirects are never followed; TLS
verification is on unless the loopback test exception was configured.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx

from .message import parse_retry_after
from .reply_parser import serialize_reply_payload


@dataclass(frozen=True)
class HttpResponse:
    """Status, JSON body and retry hint of one worker API call."""

    status_code: int
    data: dict[str, Any] | None = None
    retry_after: float | None = None
    error_code: str | None = None


class ControlPlaneClient:
    """Thin wrapper around ``httpx.Client`` with no redirects and JSON only."""

    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        timeout_seconds: float = 15.0,
        verify_tls: bool = True,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "User-Agent": "larcombe-sender/0.1.0",
        }
        self._client = httpx.Client(
            timeout=timeout_seconds,
            verify=verify_tls,
            follow_redirects=False,
            headers=headers,
            transport=transport,
            trust_env=False,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> ControlPlaneClient:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def _request(
        self,
        method: str,
        path: str,
        json_body: dict[str, Any] | None = None,
        *,
        content: bytes | None = None,
        content_type: str | None = None,
    ) -> HttpResponse:
        url = f"{self._base_url}{path}"
        if content is not None:
            headers = {"Content-Type": content_type} if content_type else None
            response = self._client.request(method, url, content=content, headers=headers)
        else:
            response = self._client.request(method, url, json=json_body)
        retry_after = parse_retry_after(response.headers.get("retry-after"))
        data: dict[str, Any] | None = None
        error_code: str | None = None
        if response.status_code not in (204,) and response.content:
            try:
                parsed = response.json()
            except ValueError:
                parsed = None
            if isinstance(parsed, dict):
                data = parsed
                raw_error = parsed.get("error")
                if isinstance(raw_error, str):
                    error_code = raw_error
        return HttpResponse(
            status_code=response.status_code,
            data=data,
            retry_after=retry_after,
            error_code=error_code,
        )

    def get_next(self) -> HttpResponse:
        """Lease at most one message (``GET /api/v1/outbox/next``)."""
        return self._request("GET", "/api/v1/outbox/next")

    def post_delivery(self, payload: dict[str, Any]) -> HttpResponse:
        """Report one delivery outcome (``POST /api/v1/delivery``)."""
        return self._request("POST", "/api/v1/delivery", json_body=payload)

    def post_reply(self, payload: dict[str, Any]) -> HttpResponse:
        """Report one inbound reply (``POST /api/v1/replies``, max 64 KiB body)."""
        return self._request(
            "POST",
            "/api/v1/replies",
            content=serialize_reply_payload(payload),
            content_type="application/json",
        )

    def whoami(self) -> HttpResponse:
        """Return token/egress diagnostics (``POST /api/v1/whoami``)."""
        return self._request("POST", "/api/v1/whoami", json_body={})
