"""Channel i sign-in, the data read with it, and renewal with refresh tokens.

Runs against tests/channeli_fake.py, which stands in for channeli.in at the
network level; nothing here contacts the real Channel i.
"""

from __future__ import annotations

import logging
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

import pytest
from cryptography.fernet import Fernet
from django.core.management import call_command
from django.utils import timezone

from issuer.datasource import channeli as source
from issuer.datasource.base import PersonAttributes
from issuer.identity import channeli as client
from issuer.identity import token_crypto
from issuer.identity.models import ChanneliAccount, Person, WalletSession
from issuer.issuance.claim_rules import photo_hash
from issuer.issuance.claims import credentials_for
from issuer.issuance.models import Credential, CredentialRevocation
from issuer.issuance.tasks import refresh_eligibility

from . import channeli_fake as fake
from .wallet_client import REDIRECT_URI, FakeWallet

Reason = CredentialRevocation.Reason


@pytest.fixture
def channeli(settings, monkeypatch, db):
    """Channel i sign-in enabled against the fake server."""
    settings.AUTH_PROVIDER = "channeli"
    settings.DATA_SOURCE = "channeli"
    settings.CHANNELI_BASE_URL = fake.BASE
    settings.CHANNELI_CLIENT_ID = fake.CLIENT_ID
    settings.CHANNELI_CLIENT_SECRET = fake.CLIENT_SECRET
    settings.CHANNELI_REDIRECT_URI = "http://testserver/auth/channeli/callback"
    settings.TOKEN_ENCRYPTION_KEY = Fernet.generate_key().decode()
    server = fake.FakeChanneli()
    monkeypatch.setattr(client, "_open", server.open)
    return server


def sign_in(wallet: FakeWallet, server: fake.FakeChanneli, user: dict | None = None):
    """The whole browser round trip; returns the wallet's session token."""
    start = wallet.start()
    assert start.status_code == 302, start.content
    consent = server.consent(start["Location"], user)
    back = wallet.client.get("/auth/channeli/callback", consent)
    assert back.status_code == 302, back.content
    redirect = urlsplit(back["Location"])
    assert f"{redirect.scheme}://{redirect.netloc}{redirect.path}" == REDIRECT_URI
    query = parse_qs(redirect.query)
    assert query["state"] == [wallet.state]
    response = wallet.exchange(query["code"][0])
    assert response.status_code == 200, response.content
    wallet.token = response.json()["access_token"]
    return wallet.token


@pytest.fixture
def signed_in(client, channeli):
    wallet = FakeWallet(client)
    sign_in(wallet, channeli)
    return wallet


@pytest.fixture
def enrolled(signed_in, settings, issuer_key):
    signed_in.device_key = signed_in.enrol_device(settings.ISSUER_ID)
    return signed_in


def account() -> ChanneliAccount:
    return ChanneliAccount.objects.get()


def stored_refresh_token() -> str | None:
    token = account().refresh_token
    return token_crypto.decrypt_text(token) if token is not None else None


def age_snapshot(hours: int = 48) -> None:
    """As if `hours` passed since sign-in: the snapshot is that old and the
    10-hour access token from sign-in has expired."""
    then = timezone.now() - timedelta(hours=hours)
    ChanneliAccount.objects.update(
        fetched_at=then, access_expires_at=then + timedelta(seconds=36000)
    )


def make_renewal_due() -> None:
    """As on renewal day: credentials near expiry, the snapshot weeks old."""
    Credential.objects.update(expires_at=timezone.now() + timedelta(days=3))
    age_snapshot(hours=27 * 24)


def slots(response, key="credentials") -> dict[str, str]:
    return {c["slot"]: c["jti"] for c in response.json()[key]}


# --- The client --------------------------------------------------------------


class TestClient:
    def test_authorise_url(self, channeli):
        query = parse_qs(urlsplit(client.authorise_url("s1")).query)
        assert query == {
            "client_id": [fake.CLIENT_ID],
            "response_type": ["code"],
            "redirect_uri": ["http://testserver/auth/channeli/callback"],
            "state": ["s1"],
            "prompt": ["login"],
        }

    def test_a_code_works_once(self, channeli):
        consent = channeli.consent(client.authorise_url("s"))
        tokens = client.exchange_code(consent["code"])
        assert tokens.expires_in == 36000
        with pytest.raises(client.GrantInvalid):
            client.exchange_code(consent["code"])

    def test_refresh_rotates_and_the_old_token_dies(self, channeli):
        consent = channeli.consent(client.authorise_url("s"))
        first = client.exchange_code(consent["code"])
        second = client.refresh(first.refresh_token)
        assert second.refresh_token != first.refresh_token
        with pytest.raises(client.GrantInvalid):
            client.refresh(first.refresh_token)

    def test_wrong_client_secret_is_our_problem_not_the_persons(
        self, channeli, settings
    ):
        settings.CHANNELI_CLIENT_SECRET = "wrong"
        with pytest.raises(client.ChanneliUnavailable) as raised:
            client.refresh("anything")
        assert raised.value.reason == "token_invalid_client"

    @pytest.mark.parametrize(
        ("status", "headers", "reason", "retry_after"),
        [
            (500, {}, "http_500", None),
            (429, {"Retry-After": "120"}, "rate_limited", 120),
            (302, {"Location": "https://elsewhere.example/"}, "http_302", None),
        ],
    )
    def test_server_trouble_is_unavailable(
        self, channeli, status, headers, reason, retry_after
    ):
        channeli.status_override["/open_auth/get_user_data/"] = (status, headers)
        with pytest.raises(client.ChanneliUnavailable) as raised:
            client.user_data("token")
        assert raised.value.reason == reason
        assert raised.value.retry_after == retry_after

    def test_network_failure_is_unavailable(self, channeli):
        channeli.down = True
        with pytest.raises(client.ChanneliUnavailable):
            client.refresh("anything")

    def test_rejected_access_token(self, channeli):
        with pytest.raises(client.GrantInvalid):
            client.user_data("not-a-token")

    def test_pictures_elsewhere_are_never_fetched(self, channeli):
        assert client.display_picture("https://evil.example/x.png", "t") is None
        assert client.display_picture("//evil.example/x.png", "t") is None
        assert channeli.calls == []

    def test_a_picture_must_be_an_image_and_small(self, channeli, settings):
        consent = channeli.consent(client.authorise_url("s"))
        token = client.exchange_code(consent["code"]).access_token
        assert client.display_picture("/media/p.png", token) == fake.PHOTO
        settings.CHANNELI_PHOTO_MAX_BYTES = 10
        with pytest.raises(client.ChanneliUnavailable):
            client.display_picture("/media/p.png", token)
        settings.CHANNELI_PHOTO_MAX_BYTES = 10**6
        channeli.photo_content_type = "text/html"
        with pytest.raises(client.ChanneliUnavailable):
            client.display_picture("/media/p.png", token)

    def test_a_missing_picture_is_none(self, channeli):
        channeli.status_override["/media/gone.png"] = (404, {})
        assert client.display_picture("/media/gone.png", "t") is None


# --- Mapping user data -------------------------------------------------------


class TestMapping:
    def test_student_with_residence(self):
        person = source.attributes_from_user_data(fake.student(), b"photo")
        assert person.subject == "4201"
        assert person.full_name == "Aarav Sharma"
        assert person.active_roles == {"Student"}
        assert person.student.degree == "Bachelor of Technology"
        assert person.student.current_year == 2
        assert person.residence.hostel_name == "Rajendra Bhawan"
        drafts = {d.slot: d.claims for d in credentials_for(person)}
        assert set(drafts) == {"student", "residence"}
        assert drafts["student"]["photo_hash"] == photo_hash(b"photo")

    def test_faculty(self):
        person = source.attributes_from_user_data(fake.faculty(), None)
        drafts = credentials_for(person)
        assert [d.slot for d in drafts] == ["facultyStaff:FacultyMember"]
        assert "photo_hash" not in drafts[0].claims

    def test_guest_gets_nothing(self):
        person = source.attributes_from_user_data(fake.guest(), None)
        assert credentials_for(person) == []

    @pytest.mark.parametrize(
        "student",
        [
            {"enrolmentNumber": "1", "currentYear": 2},
            {**fake.student()["student"], "currentYear": 0},
            {**fake.student()["student"], "currentYear": "second"},
            {**fake.student()["student"], "currentYear": True},
            "not an object",
        ],
    )
    def test_an_incomplete_student_record_is_ignored(self, student):
        person = source.attributes_from_user_data(fake.student(student=student), None)
        assert person.student is None
        assert credentials_for(person) == []  # no residence without a role ID

    def test_inactive_roles_do_not_count(self):
        data = fake.student()
        data["person"]["roles"] = [
            {"role": "Student", "activeStatus": "ActiveStatus.HAS_BEEN_ACTIVE"}
        ]
        person = source.attributes_from_user_data(data, None)
        assert person.active_roles == frozenset()
        assert credentials_for(person) == []

    @pytest.mark.parametrize("user_id", [None, "", "12a", True, 1.5])
    def test_a_usable_user_id_is_required(self, user_id):
        with pytest.raises(ValueError):
            source.attributes_from_user_data({"userId": user_id}, None)

    def test_field_paths_never_include_values(self):
        paths = source.field_paths(fake.student())
        assert "person.fullName:str" in paths
        assert "person.roles[].role:str" in paths
        assert not any("Aarav" in p or "24123001" in p for p in paths)


# --- Sign-in -----------------------------------------------------------------


class TestSignIn:
    def test_signs_in_and_stores_the_grant_encrypted(self, client, channeli):
        wallet = FakeWallet(client)
        sign_in(wallet, channeli)

        person = Person.objects.get()
        assert person.channel_i_subject == "4201"
        stored = account()
        assert stored.person == person
        raw = bytes(stored.refresh_token) + bytes(stored.snapshot)
        assert stored_refresh_token() in channeli.refresh_tokens
        assert stored_refresh_token().encode() not in raw
        assert b"Aarav" not in raw
        assert source.ChanneliDataSource().get_person("4201").full_name == (
            "Aarav Sharma"
        )
        assert source.ChanneliDataSource().get_person("4201").photo == fake.PHOTO
        me = wallet.api("get", "/api/me").json()
        assert me["sign_in_required"] is False
        assert me["name"] == "Aarav Sharma"
        assert me["account"] == "24123001"

    def test_start_sends_the_browser_to_channeli(self, client, channeli):
        start = FakeWallet(client).start()
        url = urlsplit(start["Location"])
        assert f"{url.scheme}://{url.netloc}{url.path}" == (
            f"{fake.BASE}/oauth/authorise/"
        )
        assert start["Cache-Control"] == "no-store"

    def test_a_forged_state_is_refused_before_the_code_is_used(self, client, channeli):
        wallet = FakeWallet(client)
        consent = channeli.consent(wallet.start()["Location"])
        response = client.get("/auth/channeli/callback", {**consent, "state": "forged"})
        assert response.status_code == 400
        assert channeli.grant_calls("authorization_code") == 0
        # A wrong state touches nothing: the real sign-in still finishes.
        assert client.get("/auth/channeli/callback", consent).status_code == 302

    def test_works_when_the_browser_drops_its_cookie_on_the_way_back(
        self, client, channeli
    ):
        # Chrome's private tab may come back from channeli.in without the
        # cookie it was given at /auth/wallet/start.
        from django.test import Client

        wallet = FakeWallet(client)
        consent = channeli.consent(wallet.start()["Location"])
        response = Client().get("/auth/channeli/callback", consent)
        assert response.status_code == 302
        query = parse_qs(urlsplit(response["Location"]).query)
        assert query["state"] == [wallet.state]
        assert wallet.exchange(query["code"][0]).status_code == 200

    def test_authorise_submitted_twice_returns_the_same_result(self, client, channeli):
        wallet = FakeWallet(client)
        start = wallet.start()["Location"]
        first = channeli.consent(start)
        second = channeli.consent(start)  # a second code, the same state

        one = client.get("/auth/channeli/callback", first)
        two = client.get("/auth/channeli/callback", second)
        reload = client.get("/auth/channeli/callback", first)

        assert one.status_code == two.status_code == reload.status_code == 302
        assert one["Location"] == two["Location"] == reload["Location"]
        assert channeli.grant_calls("authorization_code") == 1
        code = parse_qs(urlsplit(one["Location"]).query)["code"][0]
        assert wallet.exchange(code).status_code == 200
        assert wallet.exchange(code).status_code == 400, "still single-use"

    def test_a_repeat_after_a_failed_callback_is_an_error(self, client, channeli):
        wallet = FakeWallet(client)
        start = wallet.start()["Location"]
        state = parse_qs(urlsplit(start).query)["state"][0]
        declined = client.get(
            "/auth/channeli/callback", {"error": "access_denied", "state": state}
        )
        assert declined.status_code == 403
        again = client.get("/auth/channeli/callback", channeli.consent(start))
        assert again.status_code == 400
        assert channeli.grant_calls("authorization_code") == 0

    def test_a_sign_in_older_than_ten_minutes_is_refused(
        self, client, channeli, monkeypatch
    ):
        import time

        wallet = FakeWallet(client)
        consent = channeli.consent(wallet.start()["Location"])
        later = time.time() + 11 * 60
        monkeypatch.setattr(time, "time", lambda: later)
        assert client.get("/auth/channeli/callback", consent).status_code == 400
        assert channeli.grant_calls("authorization_code") == 0

    def test_a_callback_this_browser_did_not_start_is_refused(self, client, channeli):
        response = client.get("/auth/channeli/callback", {"code": "x", "state": "y"})
        assert response.status_code == 400
        assert channeli.calls == []

    def test_declining_consent_explains_what_happened(self, client, channeli):
        wallet = FakeWallet(client)
        state = parse_qs(urlsplit(wallet.start()["Location"]).query)["state"][0]
        response = client.get(
            "/auth/channeli/callback", {"error": "access_denied", "state": state}
        )
        assert response.status_code == 403
        assert b"did not allow" in response.content

    def test_a_code_reused_or_expired_asks_to_start_again(self, client, channeli):
        wallet = FakeWallet(client)
        consent = channeli.consent(wallet.start()["Location"])
        channeli.codes.clear()  # as if the 60 seconds ran out
        response = client.get("/auth/channeli/callback", consent)
        assert response.status_code == 400
        assert b"took too long" in response.content

    def test_channeli_down_during_sign_in(self, client, channeli):
        wallet = FakeWallet(client)
        consent = channeli.consent(wallet.start()["Location"])
        channeli.down = True
        response = client.get("/auth/channeli/callback", consent)
        assert response.status_code == 503
        assert not ChanneliAccount.objects.exists()

    def test_signing_in_again_replaces_and_revokes_the_old_grant(
        self, client, channeli
    ):
        wallet = FakeWallet(client)
        sign_in(wallet, channeli)
        first = stored_refresh_token()
        sign_in(FakeWallet(client), channeli)
        assert stored_refresh_token() != first
        assert first in channeli.revoked
        assert ChanneliAccount.objects.count() == 1

    def test_not_configured_means_not_available(self, client, channeli, settings):
        settings.TOKEN_ENCRYPTION_KEY = ""
        response = FakeWallet(client).start()
        assert response.status_code == 403
        assert channeli.calls == []

    def test_configuration_checks(self, channeli, settings):
        from issuer.identity.checks import channeli_configuration

        assert channeli_configuration(None) == []
        settings.CHANNELI_CLIENT_SECRET = ""
        settings.DATA_SOURCE = "seeded"
        ids = {e.id for e in channeli_configuration(None)}
        assert ids == {"identity.E001"}
        settings.AUTH_PROVIDER = "seeded"
        settings.DATA_SOURCE = "channeli"
        assert {e.id for e in channeli_configuration(None)} == {"identity.E002"}

    def test_logout_revokes_the_grant_and_keeps_the_snapshot(self, signed_in, channeli):
        token = stored_refresh_token()
        assert signed_in.api("post", "/api/auth/logout", {}).status_code == 204
        assert token in channeli.revoked
        assert account().refresh_token is None
        assert source.ChanneliDataSource().get_person("4201") is not None

    def test_tokens_never_reach_the_logs(self, client, channeli, caplog, settings):
        settings.CHANNELI_LOG_FIELD_NAMES = True
        with caplog.at_level(logging.DEBUG):
            sign_in(FakeWallet(client), channeli)
        assert "Channel i user data fields" in caplog.text
        for secret in [*channeli.refresh_tokens, *channeli.access_tokens]:
            assert secret not in caplog.text
        assert "Aarav" not in caplog.text


# --- Credentials and renewal -------------------------------------------------


class TestRenewal:
    def test_first_credentials_come_from_the_sign_in_data(self, enrolled, channeli):
        response = enrolled.sync(held=[])
        assert set(slots(response)) == {"student", "residence"}
        assert channeli.grant_calls("refresh_token") == 0

    def test_ordinary_syncs_never_contact_channeli(self, enrolled, channeli):
        enrolled.sync(held=[])
        age_snapshot()
        calls = len(channeli.calls)
        response = enrolled.sync()
        assert response.status_code == 200
        assert response.json()["credentials"] == []
        assert len(channeli.calls) == calls

    def test_daily_check_never_contacts_channeli(self, enrolled, channeli):
        enrolled.sync(held=[])
        age_snapshot()
        calls = len(channeli.calls)
        refresh_eligibility()
        assert len(channeli.calls) == calls

    def test_renewal_reads_channeli_again_and_stores_the_new_token(
        self, enrolled, channeli
    ):
        first = slots(enrolled.sync(held=[]))
        old_token = stored_refresh_token()
        make_renewal_due()

        response = enrolled.sync(held=list(first.values()))

        assert response.status_code == 200
        assert set(slots(response)) == {"student", "residence"}
        assert channeli.grant_calls("refresh_token") == 1
        assert stored_refresh_token() != old_token
        assert stored_refresh_token() in channeli.refresh_tokens
        assert old_token not in channeli.refresh_tokens
        assert timezone.now() - account().fetched_at < timedelta(minutes=1)
        assert response.json()["sign_in_required"] is False

    def test_changes_are_picked_up_only_at_renewal(self, enrolled, channeli):
        first = slots(enrolled.sync(held=[]))
        channeli.user["residentialInformation"] = {
            "residence": {"name": "Govind Bhawan"},
            "roomNumber": "G-101",
        }
        age_snapshot()
        assert enrolled.sync(held=list(first.values())).json()["credentials"] == []

        make_renewal_due()
        response = enrolled.sync(held=list(first.values()))

        assert set(slots(response)) == {"student", "residence"}
        residence = Credential.objects.get(jti=first["residence"])
        assert residence.revocation.reason == Reason.DATA_CHANGED

    def test_a_refused_refresh_asks_to_sign_in_and_keeps_current_cards(
        self, enrolled, channeli
    ):
        first = slots(enrolled.sync(held=[]))
        channeli.revoke_all_grants()
        make_renewal_due()

        response = enrolled.sync(held=list(first.values()))

        assert response.status_code == 200
        assert response.json()["credentials"] == []
        assert response.json()["sign_in_required"] is True
        assert set(slots(response, "active")) == {"student", "residence"}
        assert not CredentialRevocation.objects.exists()
        assert account().refresh_token is None
        assert enrolled.api("get", "/api/me").json()["sign_in_required"] is True
        # Asking again does not hammer Channel i: there is no grant to try.
        calls = channeli.grant_calls("refresh_token")
        enrolled.sync(held=list(first.values()))
        assert channeli.grant_calls("refresh_token") == calls

    def test_signing_in_again_renews(self, enrolled, channeli, settings):
        first = slots(enrolled.sync(held=[]))
        channeli.revoke_all_grants()
        make_renewal_due()
        enrolled.sync(held=list(first.values()))

        sign_in(enrolled, channeli)
        # Signing in creates a new session; enrolling the same key re-links it.
        enrolled.enrol_device(settings.ISSUER_ID, key=enrolled.device_key)
        response = enrolled.sync(held=list(first.values()))

        assert set(slots(response)) == {"student", "residence"}
        assert response.json()["sign_in_required"] is False

    def test_channeli_down_at_renewal_changes_nothing(self, enrolled, channeli):
        first = slots(enrolled.sync(held=[]))
        token = stored_refresh_token()
        make_renewal_due()
        channeli.down = True

        response = enrolled.sync(held=list(first.values()))

        assert response.status_code == 503
        assert response.json()["error"] == "data_source_unavailable"
        assert stored_refresh_token() == token
        assert account().sign_in_required_at is None
        assert not CredentialRevocation.objects.exists()

    def test_rate_limited_at_renewal_keeps_the_token(self, enrolled, channeli):
        first = slots(enrolled.sync(held=[]))
        token = stored_refresh_token()
        make_renewal_due()
        channeli.status_override["/open_auth/token/"] = (429, {"Retry-After": "60"})

        response = enrolled.sync(held=list(first.values()))

        assert response.status_code == 503
        assert stored_refresh_token() == token
        assert account().sign_in_required_at is None

    def test_the_new_token_survives_a_failure_after_refreshing(
        self, enrolled, channeli
    ):
        first = slots(enrolled.sync(held=[]))
        old_token = stored_refresh_token()
        make_renewal_due()
        channeli.status_override["/open_auth/get_user_data/"] = (500, {})

        assert enrolled.sync(held=list(first.values())).status_code == 503

        # The rotated token was saved; the old one is already dead at Channel i.
        assert stored_refresh_token() != old_token
        assert stored_refresh_token() in channeli.refresh_tokens
        del channeli.status_override["/open_auth/get_user_data/"]
        response = enrolled.sync(held=list(first.values()))
        assert set(slots(response)) == {"student", "residence"}
        # The cached access token was reused: no second refresh needed.
        assert channeli.grant_calls("refresh_token") == 1

    def test_a_valid_access_token_is_used_before_the_refresh_token(
        self, enrolled, channeli
    ):
        first = slots(enrolled.sync(held=[]))
        # Old data, but the access token from sign-in is still valid.
        ChanneliAccount.objects.update(fetched_at=timezone.now() - timedelta(hours=30))
        response = enrolled.sync(held=[first["student"]])
        assert set(slots(response)) == {"residence"}
        assert channeli.grant_calls("refresh_token") == 0

    def test_a_lost_card_with_old_data_reads_channeli_first(self, enrolled, channeli):
        first = slots(enrolled.sync(held=[]))
        age_snapshot()
        response = enrolled.sync(held=[first["student"]])  # residence lost
        assert set(slots(response)) == {"residence"}
        assert channeli.grant_calls("refresh_token") == 1

    def test_someone_never_eligible_stays_signed_in_with_nothing(
        self, client, channeli, settings, issuer_key
    ):
        wallet = FakeWallet(client)
        sign_in(wallet, channeli, fake.guest())
        wallet.enrol_device(settings.ISSUER_ID)

        for _ in range(2):
            response = wallet.sync(held=[])
            assert response.status_code == 200
            assert response.json()["active"] == []
        assert WalletSession.objects.filter(revoked_at__isnull=True).count() == 1

    def test_losing_every_role_at_renewal_ends_the_session(self, enrolled, channeli):
        first = slots(enrolled.sync(held=[]))
        channeli.user["person"]["roles"] = [
            {"role": "Student", "activeStatus": "ActiveStatus.HAS_BEEN_ACTIVE"}
        ]
        make_renewal_due()
        response = enrolled.sync(held=list(first.values()))
        assert response.json()["active"] == []
        assert enrolled.sync().status_code == 401


# --- Key rotation ------------------------------------------------------------


def test_rotating_the_encryption_key(signed_in, settings):
    token = stored_refresh_token()
    old_key = settings.TOKEN_ENCRYPTION_KEY
    settings.TOKEN_ENCRYPTION_KEY = f"{Fernet.generate_key().decode()},{old_key}"
    call_command("rotate_channeli_encryption", verbosity=0)
    settings.TOKEN_ENCRYPTION_KEY = settings.TOKEN_ENCRYPTION_KEY.split(",")[0]
    assert stored_refresh_token() == token
    assert isinstance(source.ChanneliDataSource().get_person("4201"), PersonAttributes)


def test_a_lost_encryption_key_asks_to_sign_in_and_revokes_nothing(
    enrolled, channeli, settings
):
    first = slots(enrolled.sync(held=[]))
    settings.TOKEN_ENCRYPTION_KEY = Fernet.generate_key().decode()

    assert enrolled.sync(held=list(first.values())).status_code == 503
    assert enrolled.api("get", "/api/me").json()["sign_in_required"] is True
    assert not CredentialRevocation.objects.exists()

    sign_in(enrolled, channeli)
    enrolled.enrol_device(settings.ISSUER_ID, key=enrolled.device_key)
    response = enrolled.sync(held=list(first.values()))
    assert response.status_code == 200
    assert response.json()["sign_in_required"] is False


@pytest.mark.django_db(transaction=True)
def test_two_renewals_at_once_refresh_only_once(client, channeli, settings):
    """Two requests renewing together must not both spend the refresh token
    (the second would get invalid_grant and wrongly ask to sign in)."""
    import threading

    from django.db import connection

    sign_in(FakeWallet(client), channeli)
    age_snapshot()
    subject = Person.objects.get().channel_i_subject
    barrier = threading.Barrier(2)
    errors: list[BaseException] = []

    def renew() -> None:
        try:
            barrier.wait()
            source.ChanneliDataSource().refresh(subject, timezone.now())
        except BaseException as exc:  # noqa: BLE001 - reported below
            errors.append(exc)
        finally:
            connection.close()

    threads = [threading.Thread(target=renew) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    assert channeli.grant_calls("refresh_token") == 1
    assert stored_refresh_token() in channeli.refresh_tokens
    assert account().sign_in_required_at is None


class TestStudentMapping:
    def test_the_documented_nested_shape_maps_the_same(self):
        flat = source.attributes_from_user_data(fake.student(), None)
        nested = source.attributes_from_user_data(fake.documented_student(), None)
        assert flat.student is not None
        assert flat.residence is not None
        assert nested == flat

    def test_flat_keys_give_every_credential(self):
        person = source.attributes_from_user_data(fake.student(), None)
        assert [d.slot for d in credentials_for(person)] == ["student", "residence"]
        assert person.student.branch == "Computer Science and Engineering"
        assert person.residence.hostel_name == "Rajendra Bhawan"

    def test_year_as_a_string_of_digits_is_accepted(self):
        data = fake.student()
        data["student"]["currentYear"] = "3"
        attributes = source.attributes_from_user_data(data, None)
        assert attributes.student is not None
        assert attributes.student.current_year == 3

    def test_the_warning_names_the_unusable_fields_not_their_values(self, caplog):
        data = fake.student()
        del data["student"]["branch department name"]
        data["student"]["currentYear"] = "third"

        with caplog.at_level("WARNING"):
            attributes = source.attributes_from_user_data(data, None)

        assert attributes.student is None
        assert "student.branch.department.name" in caplog.text
        assert "student.currentYear (str)" in caplog.text
        assert "third" not in caplog.text
        assert data["student"]["enrolmentNumber"] not in caplog.text

    def test_username_is_kept_for_display_and_survives_the_snapshot(
        self, enrolled, channeli
    ):
        enrolled.sync(held=[])
        account = ChanneliAccount.objects.get()
        assert source._decode_snapshot(account).username == "24123001"
