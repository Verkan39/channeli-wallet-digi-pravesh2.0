"""Shared API conventions.

Every API error has the same JSON shape, documented in API.md:

    {"error": "<machine-readable code>", "detail": "<human-readable message>"}
"""

from __future__ import annotations

from rest_framework import status
from rest_framework.exceptions import APIException, ValidationError
from rest_framework.views import exception_handler as drf_exception_handler


class ApiError(APIException):
    """An API error with an explicit HTTP status and error code. `extra`
    adds fields to the error body, such as a more specific `reason`."""

    def __init__(
        self, status_code: int, code: str, detail: str, extra: dict | None = None
    ) -> None:
        super().__init__(detail=detail, code=code)
        self.status_code = status_code
        self.error_code = code
        self.extra = extra or {}


def bad_request(code: str, detail: str, **extra) -> ApiError:
    return ApiError(status.HTTP_400_BAD_REQUEST, code, detail, extra)


def forbidden(code: str, detail: str, **extra) -> ApiError:
    return ApiError(status.HTTP_403_FORBIDDEN, code, detail, extra)


def wallet_suspended() -> ApiError:
    return forbidden(
        "wallet_suspended",
        "Your wallet is suspended. Contact the Channel i Wallet admin.",
    )


def conflict(code: str, detail: str, **extra) -> ApiError:
    return ApiError(status.HTTP_409_CONFLICT, code, detail, extra)


def exception_handler(exc, context):
    response = drf_exception_handler(exc, context)
    if response is None:
        return None
    extra = {}
    if hasattr(exc, "error_code"):  # ApiError, or an error shaped like it
        code = exc.error_code
        detail = str(exc.detail)
        extra = getattr(exc, "extra", {})
    elif isinstance(exc, ValidationError):
        code = "invalid_request"
        detail = _flatten(exc.detail)
    else:
        code = getattr(exc, "default_code", "error")
        detail = str(getattr(exc, "detail", exc))
    response.data = {"error": code, "detail": detail, **extra}
    return response


def _flatten(detail) -> str:
    """Turns DRF's nested validation messages into one readable line."""
    if isinstance(detail, dict):
        return "; ".join(
            f"{field}: {_flatten(value)}" for field, value in detail.items()
        )
    if isinstance(detail, list):
        return " ".join(_flatten(item) for item in detail)
    return str(detail)
