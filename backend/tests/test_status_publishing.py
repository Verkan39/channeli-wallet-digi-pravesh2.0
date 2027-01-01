import zlib
from datetime import timedelta
from io import StringIO

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from django.utils import timezone

from issuer.issuance.models import CredentialRevocation
from issuer.issuance.revocation import revoke_credentials
from issuer.jose import b64url_decode, decode_unverified, verify_jws
from issuer.signing.models import IssuerSigningKey
from issuer.status import tasks
from issuer.status.allocation import current_status_list
from issuer.status.builder import (
    StatusListPublishError,
    build_bitstring,
    publish_status_list,
)
from issuer.status.models import StatusList

pytestmark = pytest.mark.django_db


def new_list(size: int = 2**20) -> StatusList:
    status_list = StatusList.objects.create(uri="https://pending.example", size=size)
    status_list.uri = f"http://localhost:8000/status/{status_list.pk}"
    status_list.save()
    return status_list


def bits_of(token: str) -> bytes:
    _, payload = decode_unverified(token)
    return zlib.decompress(b64url_decode(payload["status_list"]["lst"]))


def bit(bits: bytes, index: int) -> int:
    return (bits[index // 8] >> (index % 8)) & 1


class TestBitstring:
    def test_sets_bits_least_significant_first(self):
        assert build_bitstring(16, [0, 1, 9]) == bytes([0b00000011, 0b00000010])

    def test_rejects_indexes_outside_the_list(self):
        with pytest.raises(ValueError):
            build_bitstring(8, [8])


class TestPublishing:
    def test_signs_the_profile_with_revoked_held_slots_set(
        self, make_credential, settings
    ):
        status_list = new_list()
        live = make_credential(status_list, 10)
        revoked = make_credential(status_list, 500_000)
        released = make_credential(status_list, 700_000, expires_in=-timedelta(days=30))
        for credential in (revoked, released):
            CredentialRevocation.objects.create(credential=credential, reason="admin")
        released.slot_released = True
        released.save()

        published = publish_status_list(status_list.pk)

        key = IssuerSigningKey.objects.get(state="active")
        header, payload = verify_jws(
            published.token, key.public_jwk, expected_typ="statuslist+jwt"
        )
        assert header == {"alg": "ES256", "kid": key.kid, "typ": "statuslist+jwt"}
        assert list(payload) == ["iss", "sub", "iat", "ttl", "status_list"]
        assert payload["iss"] == settings.ISSUER_ID
        assert payload["sub"] == status_list.uri
        assert payload["ttl"] == 86400 and "exp" not in payload
        assert payload["status_list"]["bits"] == 1
        bits = bits_of(published.token)
        assert len(bits) == 2**20 // 8
        assert bit(bits, revoked.status_list_index) == 1
        assert bit(bits, live.status_list_index) == 0
        assert bit(bits, released.status_list_index) == 0  # reused slot stays 0
        assert sum(bin(b).count("1") for b in bits) == 1
        assert (published.version, published.revoked_count) == (1, 1)
        assert published.issuer_key == key
        assert len(published.token_digest) == 64

    def test_republishing_bumps_the_version_and_refreshes_iat(self, make_credential):
        status_list = new_list()
        first = publish_status_list(status_list.pk)
        StatusList.objects.filter(pk=status_list.pk).update(
            issued_at=first.issued_at - timedelta(hours=1)
        )

        second = publish_status_list(status_list.pk)

        assert second.version == 2
        assert second.issued_at > first.issued_at - timedelta(hours=1)
        _, payload = decode_unverified(second.token)
        assert payload["iat"] == int(second.issued_at.timestamp())

    def test_without_a_signing_key_the_previous_version_stays(self, make_credential):
        status_list = new_list()
        first = publish_status_list(status_list.pk)
        IssuerSigningKey.objects.update(state="retiring")

        with pytest.raises(StatusListPublishError):
            publish_status_list(status_list.pk)

        status_list.refresh_from_db()
        assert status_list.version == 1 and status_list.token == first.token


class TestTriggers:
    def test_a_revocation_publishes_the_list(
        self, make_credential, celery_eager, django_capture_on_commit_callbacks
    ):
        status_list = new_list()
        credential = make_credential(status_list, 42)
        publish_status_list(status_list.pk)

        with django_capture_on_commit_callbacks(execute=True):
            revoke_credentials([credential], "admin")

        status_list.refresh_from_db()
        assert status_list.version == 2
        assert bit(bits_of(status_list.token), 42) == 1

    def test_a_burst_of_revocations_is_published_once(
        self, make_credential, monkeypatch
    ):
        calls = []
        monkeypatch.setattr(
            tasks.publish_status_list_task,
            "apply_async",
            lambda args, countdown: calls.append((args, countdown)),
        )
        status_list = new_list()

        for _ in range(5):
            tasks._enqueue(status_list.pk)

        assert calls == [([status_list.pk], 10)]

    def test_the_task_clears_the_pending_flag_first(self, make_credential, monkeypatch):
        calls = []
        monkeypatch.setattr(
            tasks.publish_status_list_task,
            "apply_async",
            lambda args, countdown: calls.append(args),
        )
        status_list = new_list()
        tasks._enqueue(status_list.pk)
        tasks.publish_status_list_task.run(status_list.pk)  # as the worker would
        tasks._enqueue(status_list.pk)
        assert len(calls) == 2

    def test_a_new_list_is_published_immediately_without_a_worker(
        self, issuer_key, monkeypatch, django_capture_on_commit_callbacks
    ):
        queued = []
        monkeypatch.setattr(
            tasks.publish_status_list_task, "apply_async", lambda **k: queued.append(k)
        )
        with django_capture_on_commit_callbacks(execute=True):
            status_list = current_status_list()

        status_list.refresh_from_db()
        assert status_list.is_published and status_list.version == 1
        assert queued == []  # no debounce, no worker needed

    def test_a_new_list_falls_back_to_the_queue_if_signing_fails(
        self, issuer_key, monkeypatch, django_capture_on_commit_callbacks
    ):
        queued = []
        monkeypatch.setattr(
            tasks.publish_status_list_task,
            "apply_async",
            lambda args, countdown: queued.append(args),
        )
        IssuerSigningKey.objects.update(state="retiring")
        with django_capture_on_commit_callbacks(execute=True):
            status_list = current_status_list()

        status_list.refresh_from_db()
        assert not status_list.is_published
        assert queued == [[status_list.pk]]

    def test_hourly_republish_continues_past_a_failing_list(
        self, make_credential, monkeypatch
    ):
        good, bad = new_list(), new_list()
        real = tasks.publish_status_list

        def flaky(status_list_id):
            if status_list_id == bad.pk:
                raise StatusListPublishError("boom")
            return real(status_list_id)

        monkeypatch.setattr(tasks, "publish_status_list", flaky)
        assert tasks.publish_all_status_lists() == {"published": 1, "failed": 1}
        good.refresh_from_db()
        assert good.version == 1

    def test_a_queueing_failure_never_fails_the_revocation(
        self, make_credential, monkeypatch, django_capture_on_commit_callbacks
    ):
        def down(*args, **kwargs):
            raise ConnectionError("redis down")

        monkeypatch.setattr(tasks.publish_status_list_task, "apply_async", down)
        credential = make_credential(new_list(), 7)

        with django_capture_on_commit_callbacks(execute=True):
            assert revoke_credentials([credential], "admin") == 1

        assert credential.revocation.reason == "admin"


class TestEndpoint:
    def test_serves_the_token_with_caching_headers(self, make_credential, client):
        status_list = new_list()
        published = publish_status_list(status_list.pk)

        response = client.get(f"/status/{status_list.pk}")

        assert response.status_code == 200
        assert response["Content-Type"] == "application/statuslist+jwt"
        assert response.content.decode() == published.token
        assert response["Cache-Control"] == "public, max-age=300"
        again = client.get(
            f"/status/{status_list.pk}", HTTP_IF_NONE_MATCH=response["ETag"]
        )
        assert again.status_code == 304

    def test_unknown_and_unpublished_lists(self, make_credential, client):
        assert client.get("/status/999").status_code == 404
        status_list = new_list()
        response = client.get(f"/status/{status_list.pk}")
        assert response.status_code == 503
        assert response["Retry-After"] == "60"

    def test_only_get(self, make_credential, client):
        status_list = new_list()
        publish_status_list(status_list.pk)
        assert client.post(f"/status/{status_list.pk}").status_code == 405


class TestHealth:
    @pytest.fixture(autouse=True)
    def _redis_up(self, monkeypatch):
        class Up:
            def ping(self):
                return True

        monkeypatch.setattr("redis.Redis.from_url", lambda *a, **k: Up())

    def test_fresh_lists_are_ok(self, make_credential, client):
        publish_status_list(new_list().pk)
        response = client.get("/healthz")
        assert response.status_code == 200
        assert response.json()["status_lists"] == "ok"

    def test_an_old_signature_is_stale(self, make_credential, client):
        status_list = new_list()
        publish_status_list(status_list.pk)
        StatusList.objects.update(issued_at=timezone.now() - timedelta(hours=3))
        response = client.get("/healthz")
        assert response.status_code == 503
        assert response.json()["status_lists"] == "stale"

    def test_an_unpublished_list_is_stale(self, make_credential, client):
        new_list()
        assert client.get("/healthz").json()["status_lists"] == "stale"


class TestManualPublishing:
    def test_admin_publish_now(self, make_credential, admin_client):
        status_list = new_list()
        admin_client.post(
            "/admin/status/statuslist/",
            {"action": "publish_now", "_selected_action": [status_list.pk]},
        )
        status_list.refresh_from_db()
        assert status_list.version == 1

    def test_admin_publish_now_reports_failures(self, make_credential, admin_client):
        status_list = new_list()
        IssuerSigningKey.objects.update(state="retiring")
        response = admin_client.post(
            "/admin/status/statuslist/",
            {"action": "publish_now", "_selected_action": [status_list.pk]},
            follow=True,
        )
        assert "not published" in response.content.decode()

    def test_command(self, make_credential):
        status_list = new_list()
        call_command("publish_status_lists", stdout=StringIO())
        status_list.refresh_from_db()
        assert status_list.version == 1
        IssuerSigningKey.objects.update(state="retiring")
        with pytest.raises(CommandError):
            call_command("publish_status_lists", stdout=StringIO(), stderr=StringIO())


def test_revoking_via_the_api_flow_reaches_the_published_list(
    enrolled, admin_client, celery_eager, django_capture_on_commit_callbacks
):
    with django_capture_on_commit_callbacks(execute=True):
        response = enrolled.sync(held=[])
    issued = {c["slot"]: c["jti"] for c in response.json()["credentials"]}
    from issuer.issuance.models import Credential

    student = Credential.objects.get(jti=issued["student"])
    status_list = student.status_list
    assert (
        bit(
            bits_of(enrolled.client.get(f"/status/{status_list.pk}").content.decode()),
            student.status_list_index,
        )
        == 0
    )

    with django_capture_on_commit_callbacks(execute=True):
        admin_client.post(
            "/admin/issuance/credential/",
            {"action": "revoke_selected", "_selected_action": [student.pk]},
        )

    token = enrolled.client.get(f"/status/{status_list.pk}").content.decode()
    assert bit(bits_of(token), student.status_list_index) == 1
    residence = Credential.objects.get(jti=issued["residence"])
    assert bit(bits_of(token), residence.status_list_index) == 0
