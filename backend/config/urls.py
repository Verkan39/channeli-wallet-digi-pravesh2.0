from django.contrib import admin
from django.urls import path

from issuer.health import healthz
from issuer.signing.views import jwks

urlpatterns = [
    path(".well-known/jwks.json", jwks, name="jwks"),
    path("healthz", healthz, name="healthz"),
    path("admin/", admin.site.urls),
]
