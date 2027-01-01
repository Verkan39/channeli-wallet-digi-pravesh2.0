import json
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from issuer.issuance.claim_rules import ClaimValueError, CredentialType
from issuer.issuance.claims import CredentialDraft
from issuer.issuance.sdjwt import IssuanceError, build_credential, make_disclosure
from issuer.issuance.testkeys import vector_device_public_jwk, vector_issuer_signer
from issuer.jose import b64url_decode, decode_unverified, public_jwk, verify_jws
from issuer.signing.signers import InMemoryKeySigner

from .conftest import read_vector, read_vector_json

METADATA = read_vector_json("metadata.json")
STUDENT_DRAFT = CredentialDraft(
    CredentialType.STUDENT,
    {
        "role": "Student",
        "degree": "B.Tech",
        "branch": "Computer Science and Engineering",
        "department": "Computer Science and Engineering",
        "current_year": 3,
        "enrolment_number": "23114001",
        "photo_hash": "A" * 43,
    },
)


def build(draft=STUDENT_DRAFT, **overrides):
    arguments = {
        "holder_jwk": vector_device_public_jwk(),
        "status_list_uri": "https://issuer.example/status/1",
        "status_list_index": 7,
        "signer": vector_issuer_signer(),
        "issuer": "https://issuer.example",
        "lifetime": timedelta(days=30),
        **overrides,
    }
    return build_credential(draft, **arguments)


def test_payload_and_header_are_byte_identical_to_the_dart_vector():
    """Same inputs as the Dart-generated Student vector must give exactly the
    same signed bytes (only the ECDSA signature may differ)."""
    entries = read_vector_json("valid/disclosures_student.json")
    reference = next(
        c for c in METADATA["credentials"] if c["credential_type"] == "student"
    )
    salts = {e["claim"]: e["salt"] for e in entries}
    draft = CredentialDraft(
        CredentialType.STUDENT, {e["claim"]: e["value"] for e in entries}
    )

    credential = build(
        draft,
        status_list_uri=METADATA["status_list_uri"],
        status_list_index=reference["status_list_index"],
        issuer=METADATA["issuer"],
        issued_at=datetime.fromisoformat(reference["issued_at"]),
        jti=reference["jti"],
        salt_for=salts.__getitem__,
    )

    dart_jwt = read_vector(reference["file"]).split("~")[0]
    assert credential.issuer_signed_jwt.split(".")[:2] == dart_jwt.split(".")[:2]
    assert [d.encoded for d in credential.disclosures] == [
        e["encoded"] for e in entries
    ]


def test_structure_follows_the_format():
    credential = build()
    header, payload = verify_jws(
        credential.issuer_signed_jwt,
        vector_issuer_signer().public_jwk,
        expected_typ="ciw+sd-jwt",
    )

    assert header == {
        "alg": "ES256",
        "kid": vector_issuer_signer().kid,
        "typ": "ciw+sd-jwt",
    }
    assert list(payload) == [
        "iss",
        "jti",
        "iat",
        "exp",
        "cnf",
        "status",
        "_sd_alg",
        "_sd",
    ]
    assert payload["exp"] - payload["iat"] == 30 * 24 * 3600
    assert payload["cnf"] == {"jwk": vector_device_public_jwk()}
    assert payload["status"] == {
        "status_list": {"uri": "https://issuer.example/status/1", "idx": 7}
    }
    assert payload["_sd"] == sorted(payload["_sd"])
    assert credential.compact.endswith("~")
    assert credential.compact.count("~") == len(STUDENT_DRAFT.claims) + 1


def test_each_claim_gets_a_fresh_128_bit_salt_and_matching_digest():
    first, second = build(), build()

    salts = [d.salt for d in first.disclosures + second.disclosures]
    assert len(set(salts)) == len(salts)
    assert all(len(b64url_decode(s)) == 16 for s in salts)
    _, payload = decode_unverified(first.issuer_signed_jwt)
    for d in first.disclosures:
        assert json.loads(b64url_decode(d.encoded)) == [d.salt, d.claim, d.value]
        assert d.digest in payload["_sd"]
    assert first.jti != second.jti


def test_non_ascii_values_are_kept_as_utf8():
    disclosure = make_disclosure("salt", "hostel_name", "Sarojini Bhawan — Annexe")
    assert "—".encode() in b64url_decode(disclosure.encoded)


def test_cnf_keeps_only_public_members():
    credential = build(
        holder_jwk={**vector_device_public_jwk(), "kid": "x", "use": "sig"}
    )
    _, payload = decode_unverified(credential.issuer_signed_jwt)
    assert set(payload["cnf"]["jwk"]) == {"kty", "crv", "x", "y"}


@pytest.mark.parametrize(
    "holder",
    [
        {**vector_device_public_jwk(), "d": "secret"},
        {**vector_device_public_jwk(), "crv": "P-384"},
        {**vector_device_public_jwk(), "y": vector_device_public_jwk()["x"]},
    ],
    ids=["private", "wrong-curve", "off-curve"],
)
def test_rejects_unusable_holder_keys(holder):
    with pytest.raises(IssuanceError):
        build(holder_jwk=holder)


@pytest.mark.parametrize(
    "overrides",
    [
        {"status_list_uri": "/status/1"},
        {"status_list_index": -1},
        {"status_list_index": True},
        {"issuer": ""},
        {"lifetime": timedelta(0)},
        {"issued_at": datetime(2026, 12, 20)},  # naive
    ],
)
def test_rejects_invalid_issuance_inputs(overrides):
    with pytest.raises(IssuanceError):
        build(**overrides)


def test_rejects_claim_values_that_break_the_rules():
    draft = CredentialDraft(CredentialType.STUDENT, {"current_year": "3"})
    with pytest.raises(ClaimValueError):
        build(draft)


def test_issued_at_is_truncated_to_whole_seconds():
    credential = build(issued_at=datetime(2026, 12, 20, 12, 0, 0, 999_000, UTC))
    assert credential.issued_at == datetime(2026, 12, 20, 12, tzinfo=UTC)


def test_self_check_catches_a_signer_whose_key_does_not_match():
    class MismatchedSigner(InMemoryKeySigner):
        """Advertises one key but signs with another."""

        def __init__(self):
            super().__init__(ec.generate_private_key(ec.SECP256R1()))
            self.public_jwk = public_jwk(
                ec.generate_private_key(ec.SECP256R1()).public_key()
            )

    with pytest.raises(IssuanceError, match="Self-check"):
        build(signer=MismatchedSigner())
