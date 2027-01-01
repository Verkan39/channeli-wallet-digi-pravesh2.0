from django.urls import path

from . import views

api_urlpatterns = [
    path("credentials/sync", views.SyncView.as_view(), name="api-credentials-sync"),
    path("me", views.MeView.as_view(), name="api-me"),
]
