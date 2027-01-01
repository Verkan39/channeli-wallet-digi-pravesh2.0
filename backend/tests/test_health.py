import pytest

from config.celery import ping


class _Redis:
    def __init__(self, healthy: bool):
        self.healthy = healthy

    def ping(self):
        if not self.healthy:
            raise ConnectionError("redis down")
        return True


@pytest.mark.django_db
def test_healthz_ok_when_database_and_redis_respond(client, monkeypatch):
    monkeypatch.setattr("redis.Redis.from_url", lambda *a, **k: _Redis(True))

    response = client.get("/healthz")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "database": "ok",
        "redis": "ok",
        "status_lists": "none",
    }


@pytest.mark.django_db
def test_healthz_unavailable_when_redis_is_down(client, monkeypatch):
    monkeypatch.setattr("redis.Redis.from_url", lambda *a, **k: _Redis(False))

    response = client.get("/healthz")

    assert response.status_code == 503
    assert response.json()["redis"] == "unavailable"


def test_celery_ping_task():
    assert ping.apply().get() == "pong"
