from django.contrib import admin
from django.urls import include, path

from issuer.devices import urls as device_urls
from issuer.health import healthz
from issuer.identity import urls as identity_urls
from issuer.issuance import urls as issuance_urls
from issuer.signing.views import jwks
from issuer.status.views import status_list

api_urlpatterns = [
    *identity_urls.api_urlpatterns,
    *device_urls.api_urlpatterns,
    *issuance_urls.api_urlpatterns,
]

urlpatterns = [
    path(".well-known/jwks.json", jwks, name="jwks"),
    path("status/<int:list_id>", status_list, name="status-list"),
    path("healthz", healthz, name="healthz"),
    *identity_urls.browser_urlpatterns,
    path("api/", include(api_urlpatterns)),
    path("admin/", admin.site.urls),
]
