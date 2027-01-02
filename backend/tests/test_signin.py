from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

import pytest
from django.utils import timezone

from issuer.identity.login import consume_login_code
from issuer.identity.models import Person, WalletSession
from issuer.identity.sessions import hash_token

from .wallet_client import REDIRECT_URI, FakeWallet

pytestmark = pytest.mark.django_db


class TestFullFlow:
    def test_wallet_signs_in_and_gets_a_session(self, wallet):
        response = wallet.exchange(wallet.login_code("ciw-demo-aarav"))

        assert response.status_code == 200
        body = response.json()
        assert body["token_type"] == "Bearer"
        assert body["access_token"].startswith("ciw_s_")
        assert body["expires_in"] == 30 * 24 * 3600
        assert body["subject"] == "ciw-demo-aarav"
        assert response["Cache-Control"] == "no-store"
        session = WalletSession.objects.get()
        assert session.token_hash == hash_token(body["access_token"])
        assert body["access_token"] not in session.token_hash

    def test_signing_in_twice_reuses_the_person(self, client, seeded_login):
        FakeWallet(client).sign_in("ciw-demo-aarav")
        FakeWallet(client).sign_in("ciw-demo-aarav")

        assert Person.objects.filter(channel_i_subject="ciw-demo-aarav").count() == 1
        assert WalletSession.objects.count() == 2

    def test_logout_revokes_the_session(self, wallet):
        wallet.sign_in()

        assert wallet.api("post", "/api/auth/logout", {}).status_code == 204
        again = wallet.api("post", "/api/auth/logout", {})
        assert again.status_code == 401

    def test_state_is_optional(self, wallet):
        wallet.start(state=None)
        picked = wallet.pick("ciw-demo-aarav")
        assert "state" not in parse_qs(urlsplit(picked["Location"]).query)


class TestStart:
    def test_rejects_unknown_redirect_uri_without_redirecting(self, wallet):
        response = wallet.start(redirect_uri="https://evil.example/callback")
        assert response.status_code == 400
        assert "Location" not in response

    @pytest.mark.parametrize(
        "overrides",
        [
            {"code_challenge_method": "plain"},
            {"code_challenge": "too-short"},
            {"code_challenge": None},
            {"state": "x" * 513},
            {"state": "line\nbreak"},
        ],
    )
    def test_rejects_invalid_parameters(self, wallet, overrides):
        assert wallet.start(**overrides).status_code == 400

    def test_seeded_sign_in_is_refused_in_production(self, wallet, settings):
        settings.ENABLE_SEEDED_LOGIN = False
        settings.DEBUG = False

        assert wallet.start().status_code == 403
        assert wallet.pick("ciw-demo-aarav").status_code == 403

    def test_picker_requires_a_sign_in_in_progress(self, wallet, client):
        assert client.get("/auth/wallet/seeded").status_code == 400
        assert wallet.pick("ciw-demo-aarav").status_code == 400

    def test_picker_lists_seeded_people_with_a_banner(self, wallet, client):
        wallet.start()
        page = client.get("/auth/wallet/seeded").content.decode()
        assert "Seeded test sign-in" in page
        assert "ciw-demo-aarav" in page

    def test_picker_rejects_unknown_people(self, wallet):
        wallet.start()
        assert wallet.pick("not-a-person").status_code == 400


class TestTokenExchange:
    def test_wrong_verifier_fails_and_burns_the_code(self, wallet):
        code = wallet.login_code("ciw-demo-aarav")

        wrong = wallet.exchange(code, verifier="x" * 64)
        retry = wallet.exchange(code)

        assert wrong.status_code == 400
        assert wrong.json()["error"] == "invalid_grant"
        assert retry.status_code == 400

    def test_a_code_works_only_once(self, wallet):
        code = wallet.login_code("ciw-demo-aarav")
        assert wallet.exchange(code).status_code == 200
        assert wallet.exchange(code).json()["error"] == "invalid_grant"

    def test_concurrent_consumption_succeeds_once(self, wallet):
        code = wallet.login_code("ciw-demo-aarav")
        assert consume_login_code(code) is not None
        assert consume_login_code(code) is None

    def test_expired_code_fails(self, wallet):
        from django.core.cache import cache

        code = wallet.login_code("ciw-demo-aarav")
        cache.clear()  # what expiry does
        assert wallet.exchange(code).json()["error"] == "invalid_grant"

    def test_redirect_uri_must_match(self, wallet, settings):
        settings.WALLET_REDIRECT_URIS = [REDIRECT_URI, "ciwallet://other"]
        code = wallet.login_code("ciw-demo-aarav")
        response = wallet.exchange(code, redirect_uri="ciwallet://other")
        assert response.json()["error"] == "invalid_grant"

    @pytest.mark.parametrize("missing", ["code", "code_verifier", "redirect_uri"])
    def test_missing_fields_are_invalid_requests(self, wallet, missing):
        body = {"code": "c", "code_verifier": "v", "redirect_uri": REDIRECT_URI}
        del body[missing]
        response = wallet.client.post(
            "/api/auth/token", body, content_type="application/json"
        )
        assert response.status_code == 400
        assert response.json()["error"] == "invalid_request"

    def test_is_rate_limited(self, wallet, monkeypatch):
        # DRF binds throttle rates at import time, so patch them where used.
        monkeypatch.setattr(
            "rest_framework.throttling.ScopedRateThrottle.THROTTLE_RATES",
            {"auth_token": "2/min"},
        )
        responses = [wallet.exchange("ciw_c_nope") for _ in range(3)]
        assert [r.status_code for r in responses] == [400, 400, 429]
        assert responses[2].json()["error"] == "throttled"

    def test_a_made_up_forwarded_address_does_not_reset_the_limit(
        self, wallet, monkeypatch
    ):
        monkeypatch.setattr(
            "rest_framework.throttling.ScopedRateThrottle.THROTTLE_RATES",
            {"auth_token": "2/min"},
        )
        body = {
            "code": "ciw_c_nope",
            "code_verifier": "v",
            "redirect_uri": REDIRECT_URI,
        }
        statuses = [
            wallet.client.post(
                "/api/auth/token",
                body,
                content_type="application/json",
                HTTP_X_FORWARDED_FOR=f"203.0.113.{n}",
            ).status_code
            for n in range(3)
        ]
        assert statuses == [400, 400, 429]

    def test_behind_a_proxy_the_address_it_saw_is_used(
        self, wallet, monkeypatch, settings
    ):
        monkeypatch.setattr(
            "rest_framework.throttling.ScopedRateThrottle.THROTTLE_RATES",
            {"auth_token": "2/min"},
        )
        settings.REST_FRAMEWORK = {**settings.REST_FRAMEWORK, "NUM_PROXIES": 1}
        body = {
            "code": "ciw_c_nope",
            "code_verifier": "v",
            "redirect_uri": REDIRECT_URI,
        }

        def post(forwarded):
            return wallet.client.post(
                "/api/auth/token",
                body,
                content_type="application/json",
                HTTP_X_FORWARDED_FOR=forwarded,
            ).status_code

        # The client prepends junk; the proxy appends the real address.
        assert [post(f"10.9.9.{n}, 198.51.100.7") for n in range(3)] == [400, 400, 429]
        assert post("198.51.100.8") == 400, "another real client has its own limit"


class TestSessionAuthentication:
    def call(self, client, header=None):
        kwargs = {"HTTP_AUTHORIZATION": header} if header else {}
        return client.post(
            "/api/auth/logout", {}, content_type="application/json", **kwargs
        )

    def test_missing_credentials_get_401_with_bearer_challenge(self, client, db):
        response = self.call(client)
        assert response.status_code == 401
        assert response["WWW-Authenticate"].startswith("Bearer")

    @pytest.mark.parametrize(
        "header", ["Bearer", "Bearer a b", "Bearer not-a-token", "Bearer ciw_s_unknown"]
    )
    def test_invalid_tokens_get_401(self, client, db, header):
        assert self.call(client, header).status_code == 401

    def test_expired_session_gets_401(self, wallet):
        token = wallet.sign_in()
        WalletSession.objects.update(expires_at=timezone.now() - timedelta(seconds=1))
        assert self.call(wallet.client, f"Bearer {token}").status_code == 401

    def test_revoked_session_gets_401(self, wallet):
        token = wallet.sign_in()
        WalletSession.objects.update(revoked_at=timezone.now())
        assert self.call(wallet.client, f"Bearer {token}").status_code == 401

    def test_records_last_seen(self, wallet):
        wallet.sign_in()
        wallet.api("post", "/api/auth/logout", {})
        assert WalletSession.objects.get().last_seen_at is not None
