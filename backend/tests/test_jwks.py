import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction

from issuer.jose import jwk_thumbprint, public_jwk
from issuer.signing.models import IssuerSigningKey

State = IssuerSigningKey.State


def make_key(state: str) -> IssuerSigningKey:
    jwk = public_jwk(ec.generate_private_key(ec.SECP256R1()).public_key())
    return IssuerSigningKey.objects.create(
        kid=jwk_thumbprint(jwk),
        backend=IssuerSigningKey.Backend.LOCAL,
        key_ref="unused.pem",
        public_jwk=jwk,
        state=state,
    )


@pytest.mark.django_db
class TestJwksEndpoint:
    def test_publishes_staged_active_and_retiring_keys_only(self, client):
        published = {
            make_key(s).kid for s in (State.STAGED, State.ACTIVE, State.RETIRING)
        }
        make_key(State.RETIRED)
        make_key(State.COMPROMISED)

        response = client.get("/.well-known/jwks.json")

        assert response.status_code == 200
        assert {key["kid"] for key in response.json()["keys"]} == published

    def test_entries_are_public_es256_signing_keys(self, client):
        key = make_key(State.ACTIVE)

        (entry,) = client.get("/.well-known/jwks.json").json()["keys"]

        assert entry == {**key.public_jwk, "kid": key.kid, "alg": "ES256", "use": "sig"}
        assert "d" not in entry

    def test_is_cacheable_and_supports_conditional_requests(self, client, settings):
        settings.JWKS_CACHE_SECONDS = 300
        make_key(State.ACTIVE)

        first = client.get("/.well-known/jwks.json")
        again = client.get("/.well-known/jwks.json", HTTP_IF_NONE_MATCH=first["ETag"])

        assert first["Content-Type"] == "application/json"
        assert first["Cache-Control"] == "public, max-age=300"
        assert again.status_code == 304

    def test_empty_when_no_key_is_published(self, client):
        assert client.get("/.well-known/jwks.json").json() == {"keys": []}

    def test_only_get_is_allowed(self, client):
        assert client.post("/.well-known/jwks.json").status_code == 405


@pytest.mark.django_db
class TestIssuerSigningKeyModel:
    def test_database_allows_only_one_active_key(self):
        make_key(State.ACTIVE)
        with pytest.raises(IntegrityError), transaction.atomic():
            make_key(State.ACTIVE)

    def test_kid_must_be_the_thumbprint(self):
        jwk = public_jwk(ec.generate_private_key(ec.SECP256R1()).public_key())
        with pytest.raises(ValidationError):
            IssuerSigningKey.objects.create(
                kid="not-the-thumbprint",
                backend=IssuerSigningKey.Backend.LOCAL,
                key_ref="k.pem",
                public_jwk=jwk,
            )

    def test_public_jwk_must_not_carry_extra_or_private_members(self):
        key = ec.generate_private_key(ec.SECP256R1())
        jwk = public_jwk(key.public_key())
        for extra in ({"d": "secret"}, {"kid": "x"}):
            with pytest.raises(ValidationError):
                IssuerSigningKey.objects.create(
                    kid=jwk_thumbprint(jwk),
                    backend=IssuerSigningKey.Backend.LOCAL,
                    key_ref="k.pem",
                    public_jwk={**jwk, **extra},
                )
