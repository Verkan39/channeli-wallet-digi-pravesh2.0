from django.urls import path

from . import views

browser_urlpatterns = [
    path("auth/wallet/start", views.wallet_start, name="wallet-start"),
    path("auth/wallet/seeded", views.seeded_login, name="wallet-seeded-login"),
]

api_urlpatterns = [
    path("auth/token", views.TokenView.as_view(), name="api-auth-token"),
    path("auth/logout", views.LogoutView.as_view(), name="api-auth-logout"),
]
