"""Thin wrappers around the ``webauthn`` library for registration and login.

Routes call these wrappers; tests monkeypatch ``verify_registration`` and
``verify_authentication`` on this module.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import (
    AttestationConveyancePreference,
    AuthenticatorSelectionCriteria,
    AuthenticatorTransport,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)


@dataclass(frozen=True)
class RegisteredCredential:
    """Verified registration data persisted in ``passkey_credentials``."""

    credential_id: str
    public_key: bytes
    sign_count: int
    transports: list[str] | None
    aaguid: str | None
    backup_eligible: bool | None
    backup_state: bool | None


@dataclass(frozen=True)
class AuthenticatedCredential:
    """Verified authentication data returned by the library."""

    new_sign_count: int


def _descriptor(credential_id: str, transports: list[str] | None = None):
    converted = None
    if transports:
        converted = []
        for transport in transports:
            try:
                converted.append(AuthenticatorTransport(transport))
            except ValueError:
                continue
    return PublicKeyCredentialDescriptor(
        id=base64url_to_bytes(credential_id), transports=converted or None
    )


def registration_options(
    *,
    rp_id: str,
    challenge: bytes,
    user_id: bytes,
    user_name: str,
    display_name: str,
    exclude_credentials: list[tuple[str, list[str] | None]],
) -> dict:
    """Build PublicKeyCredentialCreationOptions JSON."""
    options = generate_registration_options(
        rp_id=rp_id,
        rp_name="Larcombe",
        user_id=user_id,
        user_name=user_name,
        user_display_name=display_name,
        challenge=challenge,
        timeout=60000,
        attestation=AttestationConveyancePreference.NONE,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.PREFERRED,
        ),
        exclude_credentials=[
            _descriptor(credential_id, transports)
            for credential_id, transports in exclude_credentials
        ]
        or None,
    )
    return json.loads(options_to_json(options))


def authentication_options(
    *,
    rp_id: str,
    challenge: bytes,
    allow_credentials: list[tuple[str, list[str] | None]],
) -> dict:
    """Build PublicKeyCredentialRequestOptions JSON (email-first login)."""
    options = generate_authentication_options(
        rp_id=rp_id,
        challenge=challenge,
        timeout=60000,
        allow_credentials=[
            _descriptor(credential_id, transports)
            for credential_id, transports in allow_credentials
        ]
        or None,
        user_verification=UserVerificationRequirement.PREFERRED,
    )
    return json.loads(options_to_json(options))


def verify_registration(
    *,
    credential: object,
    expected_challenge: bytes,
    expected_origin: str,
    expected_rp_id: str,
) -> RegisteredCredential:
    """Verify a registration response and normalise the stored fields."""
    verified = verify_registration_response(
        credential=credential,
        expected_challenge=expected_challenge,
        expected_origin=expected_origin,
        expected_rp_id=expected_rp_id,
    )
    raw_id = verified.credential_id
    credential_id = raw_id if isinstance(raw_id, str) else bytes_to_base64url(raw_id)
    transports = getattr(verified, "transports", None)
    aaguid = getattr(verified, "aaguid", None)
    backed_up = getattr(verified, "credential_backed_up", None)
    return RegisteredCredential(
        credential_id=credential_id,
        public_key=verified.credential_public_key,
        sign_count=int(verified.sign_count),
        transports=list(transports) if transports else None,
        aaguid=str(aaguid) if aaguid else None,
        backup_eligible=backed_up,
        backup_state=backed_up,
    )


def verify_authentication(
    *,
    credential: object,
    expected_challenge: bytes,
    expected_origin: str,
    expected_rp_id: str,
    credential_public_key: bytes,
    credential_current_sign_count: int,
) -> AuthenticatedCredential:
    """Verify an authentication response against the stored credential."""
    verified = verify_authentication_response(
        credential=credential,
        expected_challenge=expected_challenge,
        expected_origin=expected_origin,
        expected_rp_id=expected_rp_id,
        credential_public_key=credential_public_key,
        credential_current_sign_count=credential_current_sign_count,
    )
    return AuthenticatedCredential(new_sign_count=int(verified.new_sign_count))


def decode_challenge(challenge_b64: str) -> bytes:
    """Decode a stored base64url challenge to bytes."""
    return base64url_to_bytes(challenge_b64)


def encode_challenge(challenge: bytes) -> str:
    """Encode challenge bytes as base64url text for storage."""
    return bytes_to_base64url(challenge)
