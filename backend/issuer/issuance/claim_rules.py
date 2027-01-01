"""Credential types and claim value rules.

This is the Python port of `CredentialType` and `CredentialTypeClaimSchema` in
the Dart `credential_core` package; tests keep the two in agreement.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from enum import StrEnum


class CredentialType(StrEnum):
    # Values match the Dart enum names used in the shared vectors.
    STUDENT = "student"
    FACULTY_STAFF = "facultyStaff"
    RESIDENCE = "residence"


# Claim order here is the order disclosures are created in.
CLAIM_NAMES: dict[CredentialType, tuple[str, ...]] = {
    CredentialType.STUDENT: (
        "role",
        "degree",
        "branch",
        "department",
        "current_year",
        "enrolment_number",
        "photo_hash",
    ),
    CredentialType.FACULTY_STAFF: ("role", "department", "designation", "photo_hash"),
    CredentialType.RESIDENCE: ("hostel_name", "room_number", "photo_hash"),
}

ALLOWED_ROLES: dict[CredentialType, frozenset[str]] = {
    CredentialType.STUDENT: frozenset({"Student"}),
    CredentialType.FACULTY_STAFF: frozenset({"FacultyMember", "NonTeachingStaff"}),
    CredentialType.RESIDENCE: frozenset(),
}

_SHA256_B64URL = re.compile(r"^[A-Za-z0-9_-]{43}$")


class ClaimValueError(ValueError):
    """A claim name or value breaks the documented format rules."""


def validate_claim_value(
    credential_type: CredentialType, claim_name: str, value: object
) -> None:
    """Raises ClaimValueError unless the claim belongs to the type and its
    value follows the documented rule."""
    if claim_name not in CLAIM_NAMES[credential_type]:
        raise ClaimValueError(
            f"{claim_name!r} is not a claim of the {credential_type} credential."
        )
    if claim_name == "role":
        valid = isinstance(value, str) and value in ALLOWED_ROLES[credential_type]
    elif claim_name == "current_year":
        # bool is a subclass of int in Python; JSON true must not pass.
        valid = type(value) is int and 1 <= value <= 6
    elif claim_name == "photo_hash":
        valid = isinstance(value, str) and _is_sha256_b64url(value)
    else:
        valid = isinstance(value, str) and value.strip() != ""
    if not valid:
        raise ClaimValueError(
            f"{value!r} is not a valid {credential_type}.{claim_name} value."
        )


def photo_hash(photo: bytes) -> str:
    """Unpadded Base64URL SHA-256 over the original photo file bytes."""
    digest = hashlib.sha256(photo).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _is_sha256_b64url(value: str) -> bool:
    if not _SHA256_B64URL.match(value):
        return False
    try:
        decoded = base64.urlsafe_b64decode(value + "=")
    except (binascii.Error, ValueError):
        return False
    return (
        len(decoded) == 32
        and base64.urlsafe_b64encode(decoded).rstrip(b"=").decode() == value
    )
