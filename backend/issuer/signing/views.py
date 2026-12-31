import hashlib
import json

from django.conf import settings
from django.http import HttpRequest, HttpResponse
from django.views.decorators.http import require_GET

from .models import IssuerSigningKey


@require_GET
def jwks(request: HttpRequest) -> HttpResponse:
    """Publishes staged, active, and retiring issuer keys as a JWKS.

    Retired and compromised keys are never listed. Responses are cacheable and
    carry an ETag; ConditionalGetMiddleware answers matching requests with 304.
    """
    keys = IssuerSigningKey.objects.filter(
        state__in=IssuerSigningKey.PUBLISHED_STATES
    ).order_by("created_at")
    body = json.dumps(
        {"keys": [key.published_jwk() for key in keys]}, separators=(",", ":")
    ).encode("utf-8")
    response = HttpResponse(body, content_type="application/json")
    response["Cache-Control"] = f"public, max-age={settings.JWKS_CACHE_SECONDS}"
    response["ETag"] = f'"{hashlib.sha256(body).hexdigest()[:32]}"'
    return response
