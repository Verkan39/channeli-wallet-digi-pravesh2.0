from django.urls import path

from . import views

api_urlpatterns = [
    path("devices", views.DeviceListView.as_view(), name="api-devices"),
    path(
        "devices/challenge", views.ChallengeView.as_view(), name="api-device-challenge"
    ),
    path("devices/enrol", views.EnrolView.as_view(), name="api-device-enrol"),
]
