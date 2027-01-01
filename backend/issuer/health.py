import redis
from django.conf import settings
from django.db import connection
from django.http import HttpRequest, JsonResponse
from django.views.decorators.http import require_GET


@require_GET
def healthz(request: HttpRequest) -> JsonResponse:
    """Reports whether the database and Redis are reachable and whether
    every Status List was signed recently ("stale" means gates will start
    failing closed once its signature is 24 hours old)."""
    checks: dict[str, str] = {}
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
        checks["database"] = "ok"
    except Exception:  # noqa: BLE001 - any failure means unhealthy
        checks["database"] = "unavailable"
    try:
        redis.Redis.from_url(settings.REDIS_URL, socket_timeout=2).ping()
        checks["redis"] = "ok"
    except Exception:  # noqa: BLE001
        checks["redis"] = "unavailable"
    try:
        from issuer.status.models import StatusList

        lists = list(StatusList.objects.all())
        if not lists:
            checks["status_lists"] = "none"
        elif any(status_list.is_stale() for status_list in lists):
            checks["status_lists"] = "stale"
        else:
            checks["status_lists"] = "ok"
    except Exception:  # noqa: BLE001
        checks["status_lists"] = "unavailable"
    healthy = all(value in ("ok", "none") for value in checks.values())
    return JsonResponse(
        {"status": "ok" if healthy else "unavailable", **checks},
        status=200 if healthy else 503,
    )
