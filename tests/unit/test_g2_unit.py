"""G2 unit checks: TOTP, recovery codes, CSRF/origin, IP parsing, settings and passkeys."""

from __future__ import annotations

import pathlib
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from larcombe_core.app import _redact_path, _safe_next_url, _sanitize_user_agent
from larcombe_core.auth import passkey, recovery, totp
from larcombe_core.auth.ip import client_ip, is_allowed, parse_networks
from larcombe_core.auth.runtime import load_runtime_config, validate_custom_css
from larcombe_core.auth.security import (
    derive_csrf_token,
    hash_session_token,
    new_csrf_token,
    new_session_token,
    origin_allowed,
    tokens_match,
)
from larcombe_core.config import Settings

pytestmark = pytest.mark.gate_g2

RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # ASCII "12345678901234567890"


def _six_digit(secret: str, timestamp: int) -> str:
    return totp.hotp(secret, timestamp // 30, digits=6)


@pytest.mark.parametrize(
    ("timestamp", "expected"),
    [
        (59, "94287082"),
        (1111111109, "07081804"),
        (1111111111, "14050471"),
        (1234567890, "89005924"),
        (2000000000, "69279037"),
        (20000000000, "65353130"),
    ],
)
def test_totp_rfc6238_sha1_vectors(timestamp: int, expected: str) -> None:
    """The HOTP core reproduces the RFC 6238 SHA-1 test vectors (8 digits)."""
    assert totp.hotp(RFC_SECRET, timestamp // 30, digits=8) == expected


def test_totp_verify_window_and_wrong_code() -> None:
    """±1 step is accepted; outside the window or a wrong code is rejected."""
    secret = totp.generate_secret()
    now = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
    base = int(now.timestamp())
    assert totp.verify_totp(secret, _six_digit(secret, base), now=now) == base // 30
    assert totp.verify_totp(secret, _six_digit(secret, base - 30), now=now) == base // 30 - 1
    assert totp.verify_totp(secret, _six_digit(secret, base + 30), now=now) == base // 30 + 1
    assert totp.verify_totp(secret, _six_digit(secret, base - 60), now=now) is None
    assert totp.verify_totp(secret, _six_digit(secret, base + 60), now=now) is None
    assert totp.verify_totp(secret, "000000", now=now) is None
    assert totp.verify_totp(secret, "abcdef", now=now) is None
    assert totp.verify_totp(secret, "12345", now=now) is None


def test_totp_secret_length_and_uri() -> None:
    """Secrets are 160-bit base32 and the provisioning URI names the issuer."""
    secret = totp.generate_secret()
    assert len(secret) == 32
    uri = totp.provisioning_uri(secret, email="person@example.test")
    assert uri.startswith("otpauth://totp/")
    assert "issuer=Larcombe" in uri
    assert secret in uri


def test_recovery_codes_generate_hash_and_verify() -> None:
    """Ten unambiguous codes are generated; only hashed forms verify."""
    codes = recovery.generate_codes(10)
    assert len(codes) == 10
    assert len(set(codes)) == 10
    for code in codes:
        first, second = code.split("-")
        assert len(first) == 5 and len(second) == 5
        assert set(code.replace("-", "")) <= set(recovery.CODE_ALPHABET)
    code_hash = recovery.hash_code(codes[0])
    assert codes[0] not in code_hash
    assert recovery.verify_code(codes[0], code_hash)
    assert recovery.verify_code(codes[0].lower(), code_hash)
    assert not recovery.verify_code(codes[1], code_hash)


def test_session_token_hash_and_csrf_derivation() -> None:
    """Session tokens are random; hashes and CSRF values are deterministic and bound."""
    secret = b"s" * 32
    raw = new_session_token()
    assert len(raw) >= 43
    assert raw != new_session_token()
    token_hash = hash_session_token(secret, raw)
    assert len(token_hash) == 64
    assert token_hash == hash_session_token(secret, raw)
    assert token_hash != hash_session_token(b"x" * 32, raw)
    csrf_one = derive_csrf_token(secret, token_hash)
    csrf_two = derive_csrf_token(secret, hash_session_token(secret, new_session_token()))
    assert csrf_one != csrf_two
    assert "=" not in csrf_one
    assert tokens_match(csrf_one, csrf_one)
    assert not tokens_match(csrf_one, csrf_two)
    assert not tokens_match(None, csrf_one)
    assert len(new_csrf_token()) >= 43


def test_origin_rules() -> None:
    """Origin must match exactly; absent Origin falls back to Sec-Fetch-Site."""
    expected = "https://portal.example"
    assert origin_allowed(expected, None, expected)
    assert not origin_allowed("https://evil.example", None, expected)
    assert not origin_allowed("https://portal.example/", None, expected)
    assert origin_allowed(None, "same-origin", expected)
    assert origin_allowed(None, "none", expected)
    assert not origin_allowed(None, "cross-site", expected)
    assert not origin_allowed(None, "same-site", expected)
    assert origin_allowed(None, None, expected)
    assert not origin_allowed("http://localhost:8000", None, "http://localhost:8000/")


def test_trusted_proxy_client_ip_parsing() -> None:
    """XFF is trusted only from a trusted peer; the rightmost untrusted hop wins."""
    trusted = parse_networks("127.0.0.1/32,10.0.0.0/8")
    # Untrusted peer: XFF ignored entirely.
    assert client_ip("203.0.113.9", "198.51.100.1", trusted) == "203.0.113.9"
    # Trusted peer, right-to-left skips trusted proxies.
    assert client_ip("127.0.0.1", "198.51.100.1, 10.0.0.5", trusted) == "198.51.100.1"
    assert client_ip("127.0.0.1", "203.0.113.7, 198.51.100.1, 10.0.0.5", trusted) == "198.51.100.1"
    # Every hop trusted: leftmost is used.
    assert client_ip("10.0.0.1", "10.0.0.2, 10.0.0.3", trusted) == "10.0.0.2"
    # Malformed entries ignored; peer fallback when nothing usable.
    assert client_ip("127.0.0.1", "garbage, 198.51.100.8", trusted) == "198.51.100.8"
    assert client_ip("127.0.0.1", "garbage", trusted) == "127.0.0.1"
    assert client_ip("127.0.0.1", None, trusted) == "127.0.0.1"
    # IPv6 loopback.
    assert client_ip("::1", "198.51.100.9", parse_networks("::1/128")) == "198.51.100.9"
    # Malformed CIDR fails startup parsing.
    with pytest.raises(ValueError):
        parse_networks("127.0.0.1/32,not-a-cidr")
    assert is_allowed("127.0.0.1", parse_networks("127.0.0.1/32"))
    assert not is_allowed("203.0.113.1", parse_networks("127.0.0.1/32"))
    assert not is_allowed("unknown", parse_networks("127.0.0.1/32"))


def _web(tmp_path) -> object:
    root = tmp_path / "web"
    (root / "templates").mkdir(parents=True, exist_ok=True)
    (root / "static" / "css").mkdir(parents=True, exist_ok=True)
    (root / "static" / "js").mkdir(parents=True, exist_ok=True)
    (root / "static" / "css" / "style.css").write_text("body{}")
    (root / "static" / "js" / "auth.js").write_text("// auth")
    return root


def _settings(tmp_path, **overrides) -> Settings:
    values = {
        "origin": "https://portal.example",
        "rp_id": "portal.example",
        "session_secret": "s" * 40,
        "allowed_ips": "203.0.113.0/24",
        "web_dir": _web(tmp_path),
    }
    values.update(overrides)
    return Settings(**values)


def test_settings_validation_accepts_valid_configuration(tmp_path) -> None:
    """Valid https origin, matching RP ID, secret, allowlist and web dir are accepted."""
    cfg = load_runtime_config(_settings(tmp_path))
    assert cfg.origin == "https://portal.example"
    assert cfg.rp_id == "portal.example"
    assert cfg.cookie_secure is True
    assert cfg.cookie_path == "/"
    assert cfg.root_path == ""


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"origin": None}, "LARCOMBE_ORIGIN is required"),
        ({"origin": "https://portal.example/"}, "must not contain a path"),
        ({"origin": "https://portal.example/app"}, "must not contain a path"),
        ({"origin": "http://portal.example"}, "http LARCOMBE_ORIGIN is only allowed"),
        ({"rp_id": "other.example"}, "must equal the LARCOMBE_ORIGIN hostname"),
        ({"session_secret": "short"}, "at least 32 bytes"),
        ({"allowed_ips": ""}, "ADMIN_ALLOWED_IPS"),
        ({"allowed_ips": "bad-cidr"}, "invalid IP/CIDR"),
        ({"trusted_proxy_ips": "bad-proxy"}, "invalid IP/CIDR"),
    ],
)
def test_settings_validation_rejects_bad_configuration(tmp_path, overrides, message) -> None:
    """Invalid origin, RP ID, secret, allowlist or proxy list fails startup."""
    with pytest.raises(ValueError, match=message):
        load_runtime_config(_settings(tmp_path, **overrides))


def test_settings_validation_requires_complete_web_dir(tmp_path) -> None:
    """A web directory without templates or style/JS files is refused."""
    root = _web(tmp_path)
    (root / "static" / "js" / "auth.js").unlink()
    with pytest.raises(ValueError, match="web directory is incomplete"):
        load_runtime_config(
            Settings(
                origin="https://portal.example",
                rp_id="portal.example",
                session_secret="s" * 40,
                allowed_ips="203.0.113.0/24",
                web_dir=root,
            )
        )


def test_http_loopback_and_root_path_cookie_settings(tmp_path) -> None:
    """Loopback http is allowed (insecure cookie), root_path sets the cookie path."""
    cfg = load_runtime_config(
        _settings(
            tmp_path,
            origin="http://localhost:8000",
            rp_id="localhost",
            root_path="/larcombe/",
        )
    )
    assert cfg.cookie_secure is False
    assert cfg.root_path == "/larcombe"
    assert cfg.cookie_path == "/larcombe"
    forced = load_runtime_config(
        _settings(
            tmp_path,
            origin="http://localhost:8000",
            rp_id="localhost",
            cookie_secure=True,
        )
    )
    assert forced.cookie_secure is True


def test_passkey_wrappers_normalise_verified_data(monkeypatch) -> None:
    """Verification wrappers pass expected values and normalise library results."""
    captured: dict[str, object] = {}

    def fake_verify_registration(**kwargs):
        captured.update(kwargs)
        return SimpleNamespace(
            credential_id=b"cred-1",
            credential_public_key=b"public-key",
            sign_count=3,
            transports=["internal"],
            aaguid="00000000-0000-0000-0000-000000000000",
            credential_backed_up=True,
        )

    monkeypatch.setattr(passkey, "verify_registration_response", fake_verify_registration)
    verified = passkey.verify_registration(
        credential={"id": "cred-1"},
        expected_challenge=b"challenge",
        expected_origin="https://portal.example",
        expected_rp_id="portal.example",
    )
    assert captured["expected_challenge"] == b"challenge"
    assert captured["expected_rp_id"] == "portal.example"
    assert verified.public_key == b"public-key"
    assert verified.sign_count == 3
    assert verified.transports == ["internal"]
    assert verified.backup_eligible is True

    def fake_verify_authentication(**kwargs):
        captured.update(kwargs)
        return SimpleNamespace(new_sign_count=4)

    monkeypatch.setattr(passkey, "verify_authentication_response", fake_verify_authentication)
    auth = passkey.verify_authentication(
        credential={"id": "cred-1"},
        expected_challenge=b"challenge",
        expected_origin="https://portal.example",
        expected_rp_id="portal.example",
        credential_public_key=b"public-key",
        credential_current_sign_count=3,
    )
    assert auth.new_sign_count == 4
    assert captured["credential_current_sign_count"] == 3


def test_passkey_options_are_webauthn_json() -> None:
    """Registration and authentication options carry the expected public-key fields."""
    challenge = b"c" * 32
    reg = passkey.registration_options(
        rp_id="localhost",
        challenge=challenge,
        user_id=b"u" * 16,
        user_name="person@example.test",
        display_name="Person",
        exclude_credentials=[],
    )
    assert reg["rp"]["id"] == "localhost"
    assert reg["challenge"] == passkey.encode_challenge(challenge)
    assert reg["attestation"] == "none"
    auth = passkey.authentication_options(
        rp_id="localhost", challenge=challenge, allow_credentials=[]
    )
    assert auth["rpId"] == "localhost"
    assert auth["challenge"] == passkey.encode_challenge(challenge)
    assert passkey.decode_challenge(passkey.encode_challenge(challenge)) == challenge


def test_custom_css_validator_allows_child_combinator_but_rejects_html(
    tmp_path: pathlib.Path,
) -> None:
    """A `>` child combinator is valid CSS; `<`/HTML, @import and remote url() remain rejected."""
    valid = tmp_path / "ok.css"
    valid.write_text("main > section > h1 { color: #111; }", encoding="utf-8")
    assert validate_custom_css(valid) is True
    for name, body in (
        ("html.css", "body { color: red; } <script>alert(1)</script>"),
        ("import.css", "@import url(https://evil.example/x.css);"),
        ("remote.css", "body { background: url(https://evil.example/a.png); }"),
        ("js.css", "body { width: expression(alert(1)); }"),
    ):
        path = tmp_path / name
        path.write_text(body, encoding="utf-8")
        assert validate_custom_css(path) is False, name


def test_audit_path_redaction_user_agent_and_next_url_validation() -> None:
    """Invite tokens are redacted from audited paths; UA is sanitised; next is same-origin only."""
    assert _redact_path("/invite/secret-token-123") == "/invite/[redacted]"
    assert _redact_path("/login") == "/login"
    assert _safe_next_url("/account/sessions?x=1") == "/account/sessions?x=1"
    for bad in (
        "//evil.example",
        "/\\evil.example",
        "https://evil.example/x",
        "/ok\\back",
        "account/sessions",
        "",
        None,
    ):
        assert _safe_next_url(bad) is None, bad
    crafted = (
        "Browser\x00 person@example.test "
        + "a" * 40
        + " " * 10
        + "x" * 400
    )
    cleaned = _sanitize_user_agent(crafted)
    assert cleaned is not None
    assert "person@example.test" not in cleaned
    assert "a" * 24 not in cleaned
    assert len(cleaned) <= 256
    assert "\x00" not in cleaned
