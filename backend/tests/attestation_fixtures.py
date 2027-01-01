"""Builds synthetic Android Key Attestation chains for tests.

Real chains are signed by Google and cannot be produced in tests, so these
use a test root (pinned through ATTESTATION_ROOTS_FILE) and encode the
KeyDescription extension with pyasn1, an implementation independent of the
issuer's own DER reader.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ObjectIdentifier
from pyasn1.codec.der import encoder
from pyasn1.type import tag, univ

KEY_DESCRIPTION_OID = ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17")
WALLET_PACKAGE = "com.img.channeliwallet.prod"
WALLET_SIGNING_CERT = b"test wallet release signing certificate"
WALLET_DIGEST = hashlib.sha256(WALLET_SIGNING_CERT).hexdigest()


def _enc(value) -> bytes:
    return encoder.encode(value)


def _seq(*encoded: bytes) -> bytes:
    sequence = univ.SequenceOf(componentType=univ.Any())
    for part in encoded:
        sequence.append(univ.Any(part))
    return _enc(sequence)


def _set(*encoded: bytes) -> bytes:
    values = univ.SetOf(componentType=univ.Any())
    for part in encoded:
        values.append(univ.Any(part))
    return _enc(values)


def _explicit(number: int, encoded: bytes) -> bytes:
    context = tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, number)
    return _enc(univ.Any(encoded, tagSet=univ.Any.tagSet.tagExplicitly(context)))


def _int(value: int) -> bytes:
    return _enc(univ.Integer(value))


@dataclass
class KeyFacts:
    """What the KeyDescription says about the key. Defaults: a genuine,
    TEE-backed, per-use-authenticated wallet key on a verified, locked phone."""

    security_level: int = 1  # 0 software, 1 TEE, 2 StrongBox
    algorithm: int = 3  # EC
    curve: int = 1  # P-256
    purposes: tuple[int, ...] = (2,)  # SIGN
    origin: int = 0  # GENERATED
    user_auth_type: int | None = 3  # password | fingerprint
    auth_timeout: int | None = None  # None: required for every use
    no_auth_required: bool = False
    verified_boot_state: int = 0  # Verified
    device_locked: bool = True
    packages: tuple[str, ...] = (WALLET_PACKAGE,)
    signature_digests: tuple[str, ...] = (WALLET_DIGEST,)
    extra_hardware_tags: dict[int, bytes] = field(default_factory=dict)
    # Put everything in softwareEnforced instead (as software keys do).
    all_software_enforced: bool = False


def key_description(challenge: bytes, facts: KeyFacts) -> bytes:
    hardware: dict[int, bytes] = {
        1: _explicit(
            1,
            _enc(
                univ.SetOf(componentType=univ.Integer()).setComponents(
                    *(univ.Integer(p) for p in facts.purposes)
                )
            ),
        ),
        2: _explicit(2, _int(facts.algorithm)),
        10: _explicit(10, _int(facts.curve)),
        702: _explicit(702, _int(facts.origin)),
        704: _explicit(
            704,
            _seq(
                _enc(univ.OctetString(b"\x11" * 32)),
                _enc(univ.Boolean(facts.device_locked)),
                _enc(univ.Enumerated(facts.verified_boot_state)),
                _enc(univ.OctetString(b"\x22" * 32)),
            ),
        ),
    }
    if facts.no_auth_required:
        hardware[503] = _explicit(503, _enc(univ.Null("")))
    if facts.user_auth_type is not None:
        hardware[504] = _explicit(504, _int(facts.user_auth_type))
    if facts.auth_timeout is not None:
        hardware[505] = _explicit(505, _int(facts.auth_timeout))
    for number, encoded in facts.extra_hardware_tags.items():
        hardware[number] = _explicit(number, encoded)

    application_id = _seq(
        _set(
            *(
                _seq(_enc(univ.OctetString(name.encode())), _int(1))
                for name in facts.packages
            )
        ),
        _set(
            *(_enc(univ.OctetString(bytes.fromhex(d))) for d in facts.signature_digests)
        ),
    )
    software: dict[int, bytes] = {
        709: _explicit(709, _enc(univ.OctetString(application_id)))
    }
    if facts.all_software_enforced:
        software.update(hardware)
        hardware = {}

    def authorization_list(fields: dict[int, bytes]) -> bytes:
        return _seq(*(fields[n] for n in sorted(fields)))

    return _seq(
        _int(300),  # attestationVersion
        _enc(univ.Enumerated(facts.security_level)),
        _int(300),  # keyMintVersion
        _enc(univ.Enumerated(facts.security_level)),
        _enc(univ.OctetString(challenge)),
        _enc(univ.OctetString(b"")),
        authorization_list(software),
        authorization_list(hardware),
    )


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _certificate(
    subject: str,
    public_key,
    issuer: str,
    issuer_key,
    *,
    ca: bool,
    not_before: datetime,
    not_after: datetime,
    extension: bytes | None = None,
) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(_name(issuer))
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if extension is not None:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(KEY_DESCRIPTION_OID, extension), critical=False
        )
    return builder.sign(issuer_key, hashes.SHA256())


@dataclass
class FakeAttestationRoot:
    key: ec.EllipticCurvePrivateKey = field(
        default_factory=lambda: ec.generate_private_key(ec.SECP256R1())
    )

    def __post_init__(self) -> None:
        now = datetime.now(UTC)
        self.certificate = _certificate(
            "Test Attestation Root",
            self.key.public_key(),
            "Test Attestation Root",
            self.key,
            ca=True,
            not_before=now - timedelta(days=30),
            not_after=now + timedelta(days=3650),
        )

    def pem(self) -> bytes:
        return self.certificate.public_bytes(serialization.Encoding.PEM)


@dataclass
class ChainOptions:
    facts: KeyFacts = field(default_factory=KeyFacts)
    leaf_public_key: object | None = None  # default: the enrolled device key
    include_extension: bool = True
    raw_extension: bytes | None = None
    intermediate_expired: bool = False
    sign_leaf_with_wrong_key: bool = False


def build_chain(
    root: FakeAttestationRoot,
    device_key: ec.EllipticCurvePrivateKey,
    challenge: bytes,
    options: ChainOptions | None = None,
) -> tuple[list[str], list[x509.Certificate]]:
    """Returns (base64 DER chain leaf-first, certificates)."""
    options = options or ChainOptions()
    now = datetime.now(UTC)
    intermediate_key = ec.generate_private_key(ec.SECP256R1())
    intermediate = _certificate(
        "Test Attestation Intermediate",
        intermediate_key.public_key(),
        "Test Attestation Root",
        root.key,
        ca=True,
        not_before=now - timedelta(days=400 if options.intermediate_expired else 10),
        not_after=now - timedelta(days=1)
        if options.intermediate_expired
        else now + timedelta(days=365),
    )
    extension = options.raw_extension
    if extension is None and options.include_extension:
        extension = key_description(challenge, options.facts)
    signing_key = (
        ec.generate_private_key(ec.SECP256R1())
        if options.sign_leaf_with_wrong_key
        else intermediate_key
    )
    leaf = _certificate(
        "Android Keystore Key",
        options.leaf_public_key or device_key.public_key(),
        "Test Attestation Intermediate",
        signing_key,
        ca=False,
        # Real leaf dates are meaningless; the verifier ignores them.
        not_before=datetime(1970, 1, 1, tzinfo=UTC),
        not_after=datetime(2048, 1, 1, tzinfo=UTC),
        extension=extension,
    )
    certificates = [leaf, intermediate, root.certificate]
    chain = [
        base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode()
        for c in certificates
    ]
    return chain, certificates


def with_facts(**changes) -> ChainOptions:
    return ChainOptions(facts=replace(KeyFacts(), **changes))
