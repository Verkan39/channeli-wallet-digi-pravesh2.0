"""A test stand-in for the Flutter wallet app's side of the protocol."""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlsplit

from issuer.identity.pkce import s256

REDIRECT_URI = "ciwallet://auth/callback"


@dataclass
class FakeWallet:
    client: object
    verifier: str = field(default_factory=lambda: secrets.token_urlsafe(48))
    state: str = field(default_factory=lambda: secrets.token_urlsafe(16))
    token: str | None = None

    @property
    def challenge(self) -> str:
        return s256(self.verifier)

    def start(self, **overrides):
        params = {
            "code_challenge": self.challenge,
            "code_challenge_method": "S256",
            "redirect_uri": REDIRECT_URI,
            "state": self.state,
            **overrides,
        }
        params = {k: v for k, v in params.items() if v is not None}
        return self.client.get("/auth/wallet/start", params)

    def pick(self, subject: str):
        """Chooses a person on the seeded picker page."""
        return self.client.post("/auth/wallet/seeded", {"subject": subject})

    def login_code(self, subject: str) -> str:
        """Runs the browser half and returns the code from the app redirect."""
        start = self.start()
        assert start.status_code == 302, start.content
        assert start["Location"].endswith("/auth/wallet/seeded")
        picked = self.pick(subject)
        assert picked.status_code == 302, picked.content
        redirect = urlsplit(picked["Location"])
        assert f"{redirect.scheme}://{redirect.netloc}{redirect.path}" == REDIRECT_URI
        query = parse_qs(redirect.query)
        assert query["state"] == [self.state]
        return query["code"][0]

    def exchange(self, code: str, verifier: str | None = None, **overrides):
        body = {
            "code": code,
            "code_verifier": verifier or self.verifier,
            "redirect_uri": REDIRECT_URI,
            **overrides,
        }
        return self.client.post(
            "/api/auth/token", body, content_type="application/json"
        )

    def sign_in(self, subject: str = "ciw-demo-aarav") -> str:
        response = self.exchange(self.login_code(subject))
        assert response.status_code == 200, response.content
        self.token = response.json()["access_token"]
        return self.token

    def api(self, method: str, path: str, body=None, token: str | None = None):
        headers = {}
        if token or self.token:
            headers["HTTP_AUTHORIZATION"] = f"Bearer {token or self.token}"
        call = getattr(self.client, method)
        if body is None:
            return call(path, **headers)
        return call(path, body, content_type="application/json", **headers)


# Device enrolment ----------------------------------------------------------


def enrolment_proof(
    device_key,
    *,
    audience: str,
    nonce: str,
    iat: int | None = None,
    header: dict | None = None,
    payload: dict | None = None,
) -> str:
    """Builds an `enrol+jwt` the way the Dart EnrolmentProofBuilder does."""
    import time

    from issuer.jose import encode_jws, public_jwk
    from issuer.signing.signers import InMemoryKeySigner

    claims = {
        "aud": audience,
        "nonce": nonce,
        "iat": int(time.time()) if iat is None else iat,
        **(payload or {}),
    }
    protected = {
        "typ": "enrol+jwt",
        "jwk": public_jwk(device_key.public_key()),
        **(header or {}),
    }
    return encode_jws(protected, claims, InMemoryKeySigner(device_key))
