"""Android Key Attestation verification for enrolled device keys.

Given the certificate chain the wallet got from the Android Keystore when it
generated its key (with the enrolment nonce as attestation challenge), this
checks that:

1. each certificate is signed by the next, the root's public key is one of
   Google's pinned attestation roots, no certificate is expired (the leaf's
   dates are not meaningful and are skipped), and none is on Google's
   revocation list;
2. the leaf certifies exactly the key the enrolment proof was signed with;
3. the KeyDescription extension carries our challenge and describes an EC
   P-256 signing key generated inside the Keystore;

and records the proven security level, whether the genuine wallet app created
the key, verified-boot state, and whether each use needs user authentication.
The result never raises: every issue becomes a named problem, and the
enrolment policy decides what to do with them.
"""

from __future__ import annotations

import base64
import binascii
import functools
import hmac
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ObjectIdentifier
from django.conf import settings

from issuer.jose import JoseError, jwk_thumbprint, public_jwk

from . import der
from . import key_description as kd
from .revocation import revoked_serials

MAX_CHAIN_LENGTH = 10
MAX_CERTIFICATE_BYTES = 16 * 1024

# Problems that mean the attestation itself cannot be trusted.
CORE_PROBLEMS = frozenset(
    {
        "chain_unparseable",
        "chain_signature_invalid",
        "untrusted_root",
        "certificate_expired",
        "certificate_revoked",
        "key_mismatch",
        "extension_missing",
        "extension_unparseable",
        "challenge_mismatch",
        "unexpected_key_parameters",
        # Only the key's own certificate may describe a key, and every
        # certificate above it must be a CA. Without these a genuine hardware
        # key could sign a made-up certificate for a software key.
        "extension_in_issuer_certificate",
        "issuer_not_ca",
    }
)
HARDWARE_LEVELS = frozenset({"trusted_environment", "strongbox"})


@dataclass(frozen=True)
class AttestationResult:
    verified: bool
    security_level: str = "unknown"
    origin_generated: bool | None = None
    app_verified: bool | None = None  # None: the app check is not configured
    verified_boot: bool | None = None
    device_locked: bool | None = None
    user_auth_per_use: bool | None = None
    problems: tuple[str, ...] = field(default=())

    @property
    def meets_hardware_requirement(self) -> bool:
        """What ATTESTATION_POLICY=require_hardware demands."""
        return (
            self.verified
            and self.security_level in HARDWARE_LEVELS
            and self.origin_generated is True
            and self.app_verified is True
            and self.user_auth_per_use is True
            and self.verified_boot is True
            and self.device_locked is True
            and "revocation_status_unknown" not in self.problems
        )

    def to_json(self) -> dict:
        data = asdict(self)
        data["problems"] = list(self.problems)
        data["meets_hardware_requirement"] = self.meets_hardware_requirement
        return data


def unattested(problem: str) -> AttestationResult:
    return AttestationResult(verified=False, problems=(problem,))


@functools.lru_cache(maxsize=4)
def pinned_root_keys(path: str) -> frozenset[bytes]:
    """SubjectPublicKeyInfo DER of each pinned root with a supported key type."""
    keys = set()
    for certificate in x509.load_pem_x509_certificates(Path(path).read_bytes()):
        try:
            key = certificate.public_key()
        except ValueError:  # unsupported key type, such as ML-DSA
            continue
        keys.add(
            key.public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
    return frozenset(keys)


def verify_android_attestation(
    chain_b64: list[str],
    *,
    challenge: bytes,
    enrolled_jwk: dict,
    now: datetime,
) -> AttestationResult:
    if not chain_b64:
        return unattested("no_attestation_chain")
    certificates = _load_chain(chain_b64)
    if certificates is None:
        return unattested("chain_unparseable")

    problems: list[str] = []
    if not _chain_signatures_valid(certificates):
        problems.append("chain_signature_invalid")
    issuers = certificates[1:]
    if any(_describes_a_key(c) for c in issuers):
        problems.append("extension_in_issuer_certificate")
    if not all(_is_ca(c) for c in issuers):
        problems.append("issuer_not_ca")
    root_key = (
        certificates[-1]
        .public_key()
        .public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    if root_key not in pinned_root_keys(str(settings.ATTESTATION_ROOTS_FILE)):
        problems.append("untrusted_root")
    if any(
        not (c.not_valid_before_utc <= now <= c.not_valid_after_utc)
        for c in certificates[1:]
    ):
        problems.append("certificate_expired")
    revoked = revoked_serials(now)
    if revoked is None:
        problems.append("revocation_status_unknown")
    elif any(f"{c.serial_number:x}" in revoked for c in certificates):
        problems.append("certificate_revoked")
    if not _leaf_matches(certificates[0], enrolled_jwk):
        problems.append("key_mismatch")

    try:
        extension = certificates[0].extensions.get_extension_for_oid(
            ObjectIdentifier(kd.KEY_DESCRIPTION_OID)
        )
    except x509.ExtensionNotFound:
        return _result(problems + ["extension_missing"])
    try:
        description = kd.parse_key_description(extension.value.value)
        return _evaluate(description, challenge, problems)
    except (der.DerError, UnicodeDecodeError):
        return _result(problems + ["extension_unparseable"])


def _evaluate(
    description: kd.KeyDescription, challenge: bytes, problems: list[str]
) -> AttestationResult:
    if not hmac.compare_digest(description.challenge, challenge):
        problems.append("challenge_mismatch")

    algorithm = _value(description, kd.TAG_ALGORITHM)
    curve = _value(description, kd.TAG_EC_CURVE)
    holder, _ = description.lookup(kd.TAG_PURPOSE)
    purposes = holder.integer_set(kd.TAG_PURPOSE) if holder else set()
    if (
        algorithm != kd.ALGORITHM_EC
        or curve != kd.EC_CURVE_P256
        or kd.PURPOSE_SIGN not in purposes
    ):
        problems.append("unexpected_key_parameters")

    # Security properties count only when the secure hardware enforces them;
    # Android's own (softwareEnforced) list is what a compromised OS reports.
    origin_generated = (
        description.hardware_enforced.integer(kd.TAG_ORIGIN) == kd.ORIGIN_GENERATED
    )
    if not origin_generated:
        problems.append("not_generated_in_keystore")

    level = kd.SECURITY_LEVELS.get(description.attestation_security_level, "unknown")
    if level not in HARDWARE_LEVELS:
        problems.append("software_only")

    verified_boot = device_locked = None
    root_of_trust = description.root_of_trust()
    if root_of_trust is not None:
        verified_boot = root_of_trust.verified_boot_state == kd.VERIFIED_BOOT_VERIFIED
        device_locked = root_of_trust.device_locked
    if verified_boot is not True:
        problems.append("boot_not_verified")
    if device_locked is not True:
        problems.append("bootloader_unlocked")

    app_verified = _app_verified(description.application_id())
    if app_verified is None:
        problems.append("app_check_not_configured")
    elif not app_verified:
        problems.append("app_mismatch")

    user_auth_per_use = _user_auth_per_use(description)
    if not user_auth_per_use:
        problems.append("auth_not_per_use")

    return _result(
        problems,
        security_level=level,
        origin_generated=origin_generated,
        app_verified=app_verified,
        verified_boot=verified_boot,
        device_locked=device_locked,
        user_auth_per_use=user_auth_per_use,
    )


def _result(problems: list[str], **facts) -> AttestationResult:
    return AttestationResult(
        verified=not CORE_PROBLEMS.intersection(problems),
        problems=tuple(problems),
        **facts,
    )


def _load_chain(chain_b64: list[str]) -> list[x509.Certificate] | None:
    if not 2 <= len(chain_b64) <= MAX_CHAIN_LENGTH:
        return None
    certificates = []
    for item in chain_b64:
        try:
            raw = base64.b64decode(item, validate=True)
            if len(raw) > MAX_CERTIFICATE_BYTES:
                return None
            certificates.append(x509.load_der_x509_certificate(raw))
        except (binascii.Error, ValueError, TypeError):
            return None
    return certificates


def _describes_a_key(certificate: x509.Certificate) -> bool:
    try:
        certificate.extensions.get_extension_for_oid(
            ObjectIdentifier(kd.KEY_DESCRIPTION_OID)
        )
    except x509.ExtensionNotFound:
        return False
    return True


def _is_ca(certificate: x509.Certificate) -> bool:
    try:
        constraints = certificate.extensions.get_extension_for_class(
            x509.BasicConstraints
        )
    except x509.ExtensionNotFound:
        return False
    return constraints.value.ca


def _chain_signatures_valid(certificates: list[x509.Certificate]) -> bool:
    try:
        for child, parent in zip(certificates, certificates[1:], strict=False):
            child.verify_directly_issued_by(parent)
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True


def _leaf_matches(leaf: x509.Certificate, enrolled_jwk: dict) -> bool:
    key = leaf.public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(
        key.curve, ec.SECP256R1
    ):
        return False
    try:
        return jwk_thumbprint(public_jwk(key)) == jwk_thumbprint(enrolled_jwk)
    except JoseError:
        return False


def _value(description: kd.KeyDescription, tag: int) -> int | None:
    holder, _ = description.lookup(tag)
    return holder.integer(tag) if holder else None


def _app_verified(app_id: kd.AttestationApplicationId | None) -> bool | None:
    packages = set(settings.WALLET_ANDROID_PACKAGES)
    digests = {d.lower().replace(":", "") for d in settings.WALLET_ANDROID_CERT_DIGESTS}
    if not packages or not digests:
        return None
    if app_id is None:
        return False
    return bool(packages.intersection(app_id.package_names)) and bool(
        digests.intersection(app_id.signature_digests)
    )


def _user_auth_per_use(description: kd.KeyDescription) -> bool:
    """True when the secure hardware requires user authentication for every
    use: it enforces a user-auth type, and neither list allows no-auth or a
    validity window."""
    hardware = description.hardware_enforced
    auth_type = hardware.integer(kd.TAG_USER_AUTH_TYPE)
    no_auth, _ = description.lookup(kd.TAG_NO_AUTH_REQUIRED)
    timeout = _value(description, kd.TAG_AUTH_TIMEOUT)
    return bool(auth_type) and no_auth is None and not timeout


def recheck_enrollment_chain(chain_b64: list[str], enrolled_jwk: dict, at: datetime):
    """Re-runs today's checks on a chain stored at enrolment. The original
    nonce is not stored, so the challenge is taken from the chain itself: this
    rechecks the chain and key facts, not freshness (already checked then)."""
    certificates = _load_chain(chain_b64)
    challenge = b""
    if certificates is not None:
        try:
            extension = certificates[0].extensions.get_extension_for_oid(
                ObjectIdentifier(kd.KEY_DESCRIPTION_OID)
            )
            challenge = kd.parse_key_description(extension.value.value).challenge
        except (x509.ExtensionNotFound, der.DerError, UnicodeDecodeError):
            pass
    return verify_android_attestation(
        chain_b64, challenge=challenge, enrolled_jwk=enrolled_jwk, now=at
    )
