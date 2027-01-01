from django.conf import settings
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404
from django.views.decorators.http import require_GET

from .models import StatusList

STATUS_LIST_MEDIA_TYPE = "application/statuslist+jwt"


@require_GET
def status_list(request: HttpRequest, list_id: int) -> HttpResponse:
    """The latest signed Status List token. Cacheable, with an ETag;
    ConditionalGetMiddleware answers matching If-None-Match with 304."""
    status_list = get_object_or_404(StatusList, pk=list_id)
    if not status_list.is_published:
        response = HttpResponse(
            "This Status List has not been published yet.",
            status=503,
            content_type="text/plain",
        )
        response["Retry-After"] = "60"
        return response
    response = HttpResponse(status_list.token, content_type=STATUS_LIST_MEDIA_TYPE)
    response["Cache-Control"] = f"public, max-age={settings.STATUS_LIST_CACHE_SECONDS}"
    response["ETag"] = f'"{status_list.token_digest}"'
    return response
