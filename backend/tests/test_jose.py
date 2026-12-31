import json

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from issuer.jose import (
    JoseError,
    b64url_decode,
    b64url_encode,
    decode_unverified,
    der_to_raw,
    encode_jws,
    jwk_thumbprint,
    public_jwk,
    public_key_from_jwk,
    raw_to_der,
    verify_jws,
)

# RFC 7515 Appendix A.3 key; the thumbprint matches the Dart package and an
# independent Python hashlib computation.
RFC_JWK = {
    "kty": "EC",
    "crv": "P-256",
    "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
    "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
}
RFC_THUMBPRINT = "oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U"


class KeySigner:
    algorithm = "ES256"

    def __init__(self, key=None):
        self.key = key or ec.generate_private_key(ec.SECP256R1())
        self.jwk = public_jwk(self.key.public_key())

    def sign(self, signing_input: bytes) -> bytes:
        return der_to_raw(self.key.sign(signing_input, ec.ECDSA(hashes.SHA256())))


class TestBase64Url:
    def test_round_trip_is_unpadded(self):
        assert b64url_encode(b"\xfb\xff") == "-_8"
        assert b64url_decode("-_8") == b"\xfb\xff"

    @pytest.mark.parametrize("value", ["-_8=", "+/8", "a", "", "ab c", "-_9"])
    def test_rejects_padded_standard_or_non_canonical_input(self, value):
        with pytest.raises(JoseError):
            b64url_decode(value)


class TestJwk:
    def test_thumbprint_matches_rfc_key(self):
        assert jwk_thumbprint(RFC_JWK) == RFC_THUMBPRINT

    def test_thumbprint_ignores_extra_members_and_order(self):
        reordered = {"y": RFC_JWK["y"], "kid": "x", "use": "sig", **RFC_JWK}
        assert jwk_thumbprint(reordered) == RFC_THUMBPRINT

    def test_rejects_private_and_non_p256_keys(self):
        with pytest.raises(JoseError):
            jwk_thumbprint({**RFC_JWK, "d": "secret"})
        with pytest.raises(JoseError):
            jwk_thumbprint({**RFC_JWK, "crv": "P-384"})

    def test_public_jwk_round_trips_through_cryptography(self):
        key = ec.generate_private_key(ec.SECP256R1()).public_key()
        jwk = public_jwk(key)
        assert set(jwk) == {"kty", "crv", "x", "y"}
        assert public_key_from_jwk(jwk).public_numbers() == key.public_numbers()

    def test_rejects_point_not_on_curve(self):
        with pytest.raises(JoseError):
            public_key_from_jwk({**RFC_JWK, "y": RFC_JWK["x"]})


class TestSignatures:
    def test_der_and_raw_round_trip(self):
        key = ec.generate_private_key(ec.SECP256R1())
        der = key.sign(b"message", ec.ECDSA(hashes.SHA256()))
        raw = der_to_raw(der)
        assert len(raw) == 64
        assert raw_to_der(raw) == der

    def test_raw_must_be_64_bytes(self):
        with pytest.raises(JoseError):
            raw_to_der(b"\x01" * 63)


class TestJws:
    def test_sign_then_verify(self):
        signer = KeySigner()
        token = encode_jws({"typ": "example+jwt"}, {"hello": "world"}, signer)

        header, payload = verify_jws(token, signer.jwk, expected_typ="example+jwt")

        assert header == {"typ": "example+jwt", "alg": "ES256"}
        assert payload == {"hello": "world"}

    def test_uses_compact_json(self):
        token = encode_jws({}, {"a": 1, "b": [1, 2]}, KeySigner())
        body = b64url_decode(token.split(".")[1])
        assert body == b'{"a":1,"b":[1,2]}'

    def test_rejects_wrong_key(self):
        token = encode_jws({}, {"a": 1}, KeySigner())
        with pytest.raises(JoseError):
            verify_jws(token, KeySigner().jwk)

    def test_rejects_tampered_payload(self):
        signer = KeySigner()
        head, _, signature = encode_jws({}, {"a": 1}, signer).split(".")
        forged = b64url_encode(json.dumps({"a": 2}).encode())
        with pytest.raises(JoseError):
            verify_jws(f"{head}.{forged}.{signature}", signer.jwk)

    def test_rejects_alg_none_and_other_algorithms(self):
        signer = KeySigner()
        _, body, signature = encode_jws({}, {"a": 1}, signer).split(".")
        for alg in ("none", "HS256", "ES384"):
            head = b64url_encode(json.dumps({"alg": alg}).encode())
            with pytest.raises(JoseError):
                verify_jws(f"{head}.{body}.{signature}", signer.jwk)

    def test_rejects_unexpected_typ(self):
        signer = KeySigner()
        token = encode_jws({"typ": "statuslist+jwt"}, {"a": 1}, signer)
        with pytest.raises(JoseError):
            verify_jws(token, signer.jwk, expected_typ="ciw+sd-jwt")

    def test_rejects_wrong_signature_length_and_shape(self):
        signer = KeySigner()
        head, body, _ = encode_jws({}, {"a": 1}, signer).split(".")
        with pytest.raises(JoseError):
            verify_jws(f"{head}.{body}.{b64url_encode(b'x' * 63)}", signer.jwk)
        with pytest.raises(JoseError):
            decode_unverified("only.two")
