"""A fake Channel i (Omniport OAuth) for tests.

It replaces the client's single network entry point, so the real client code
(form encoding, status handling, redirects, size limits) runs unchanged. It
behaves as the Omniport docs describe: codes work once, refresh tokens rotate
(an old one is then `invalid_grant`), access tokens are bearer tokens.
"""

from __future__ import annotations

import copy
import io
import json
import secrets
import urllib.error
from email.message import Message
from urllib.parse import parse_qs, urlsplit

CLIENT_ID = "test-client-id"
CLIENT_SECRET = "test-client-secret"  # noqa: S105 - a test value
BASE = "https://channeli.test"
PHOTO = b"\x89PNG\r\n\x1a\n" + b"fake-picture" * 10


def student(user_id: int = 4201, **changes) -> dict:
    """User data as channeli.in really sends it, fully scoped: related fields
    are flattened into keys with spaces ("branch degree name"), unlike the
    nested objects in Omniport's docs (see `documented_student`)."""
    data = {
        "userId": user_id,
        "username": "24123001",
        "person": {
            "shortName": "Aarav",
            "fullName": "Aarav Sharma",
            "displayPicture": f"/media/kernel/display_pictures/{user_id}.png",
            "roles": [{"role": "Student", "activeStatus": "ActiveStatus.IS_ACTIVE"}],
            "customRoles": [],
        },
        "student": {
            "enrolmentNumber": "24123001",
            "startDate": "2024-07-20",
            "endDate": "2028-05-31",
            "currentYear": 2,
            "currentSemester": 4,
            "branch name": "Computer Science and Engineering",
            "branch degree name": "Bachelor of Technology",
            "branch department name": "Computer Science and Engineering",
        },
        "residentialInformation": {
            "residence name": "Rajendra Bhawan",
            "roomNumber": "B-214",
        },
    }
    for key, value in changes.items():
        data[key] = value
    return data


def documented_student(user_id: int = 4201) -> dict:
    """The same person in the nested shape of Omniport's documentation."""
    data = student(user_id)
    record = data["student"]
    record["branch"] = {
        "name": record.pop("branch name"),
        "degree": {"name": record.pop("branch degree name")},
        "department": {"name": record.pop("branch department name")},
    }
    info = data["residentialInformation"]
    info["residence"] = {"name": info.pop("residence name")}
    return data


def faculty(user_id: int = 7301) -> dict:
    return {
        "userId": user_id,
        "username": "fac7301",
        "person": {
            "fullName": "Meera Iyer",
            "displayPicture": None,
            "roles": [
                {"role": "FacultyMember", "activeStatus": "ActiveStatus.IS_ACTIVE"}
            ],
        },
        "facultyMember": {
            "designation": "Associate Professor",
            "department name": "Electrical Engineering",
            "employeeId": "E7301",
            "startDate": "2015-01-01",
            "endDate": None,
        },
    }


def guest(user_id: int = 9901) -> dict:
    return {
        "userId": user_id,
        "person": {
            "fullName": "Visiting Guest",
            "roles": [{"role": "Guest", "activeStatus": "ActiveStatus.IS_ACTIVE"}],
        },
    }


class _Response:
    def __init__(self, status: int, body: bytes, content_type: str) -> None:
        self.status = status
        self.headers = Message()
        self.headers["Content-Type"] = content_type
        self._body = io.BytesIO(body)

    def read(self, size: int = -1) -> bytes:
        return self._body.read(size)

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        return None


class FakeChanneli:
    def __init__(self) -> None:
        self.user = student()
        self.codes: dict[str, dict] = {}  # code -> user data at consent time
        self.refresh_tokens: dict[str, dict] = {}  # valid ones only
        self.access_tokens: dict[str, dict] = {}
        self.revoked: list[str] = []
        self.calls: list[tuple[str, str]] = []  # (method, path or grant)
        self.down = False
        # path -> (status, headers) to answer instead
        self.status_override: dict[str, tuple[int, dict]] = {}
        self.photo_content_type = "image/png"

    # What the browser does on channeli.in ------------------------------------

    def consent(self, authorise_url: str, user: dict | None = None) -> dict:
        """Approves the consent page; returns the redirect's query."""
        query = parse_qs(urlsplit(authorise_url).query)
        assert query["client_id"] == [CLIENT_ID]
        assert query["response_type"] == ["code"]
        code = secrets.token_urlsafe(16)
        self.codes[code] = {
            "user": copy.deepcopy(user or self.user),
            "redirect_uri": query["redirect_uri"][0],
        }
        return {"code": code, "state": query["state"][0]}

    # Helpers for tests --------------------------------------------------------

    def grant_calls(self, grant: str) -> int:
        return sum(1 for call in self.calls if call == ("POST", f"token:{grant}"))

    def revoke_all_grants(self) -> None:
        """As if the person removed the app's access in Channel i."""
        self.refresh_tokens.clear()
        self.access_tokens.clear()

    # The network --------------------------------------------------------------

    def open(self, request, timeout):
        url = urlsplit(request.full_url)
        assert f"{url.scheme}://{url.netloc}" == BASE, request.full_url
        if self.down:
            raise urllib.error.URLError("connection refused")
        method = request.get_method()
        path = url.path
        if path in self.status_override:
            status, headers = self.status_override[path]
            self.calls.append((method, path))
            return self._error(request, status, {"detail": "nope"}, headers)
        if method == "POST" and path == "/open_auth/token/":
            return self._token(request)
        if method == "POST" and path == "/open_auth/revoke_token/":
            form = self._form(request)
            self.calls.append((method, path))
            self.revoked.append(form["token"])
            self.refresh_tokens.pop(form["token"], None)
            return _Response(200, b"", "text/plain")
        self.calls.append((method, path))
        user = self._bearer_user(request)
        if method == "GET" and path == "/open_auth/get_user_data/":
            if user is None:
                return self._error(request, 401, {"detail": "Invalid token."})
            return _Response(200, json.dumps(user).encode(), "application/json")
        if method == "GET" and path.startswith("/media/"):
            if user is None:
                return self._error(request, 401, {"detail": "Invalid token."})
            return _Response(200, PHOTO, self.photo_content_type)
        return self._error(request, 404, {"detail": "Not found."})

    def _token(self, request):
        form = self._form(request)
        grant = form.get("grant_type")
        self.calls.append(("POST", f"token:{grant}"))
        if (form.get("client_id"), form.get("client_secret")) != (
            CLIENT_ID,
            CLIENT_SECRET,
        ):
            return self._error(request, 401, {"error": "invalid_client"})
        if grant == "authorization_code":
            entry = self.codes.pop(form.get("code", ""), None)
            if entry is None or entry["redirect_uri"] != form.get("redirect_uri"):
                return self._error(request, 400, {"error": "invalid_grant"})
            user = entry["user"]
        elif grant == "refresh_token":
            user = self.refresh_tokens.pop(form.get("refresh_token", ""), None)
            if user is None:
                return self._error(request, 400, {"error": "invalid_grant"})
            user = self.user if user["userId"] == self.user["userId"] else user
        else:
            return self._error(request, 400, {"error": "unsupported_grant_type"})
        access, refresh = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        self.access_tokens[access] = user
        self.refresh_tokens[refresh] = user
        body = {
            "access_token": access,
            "expires_in": 36000,
            "token_type": "Bearer",
            "scope": "read write",
            "refresh_token": refresh,
        }
        return _Response(200, json.dumps(body).encode(), "application/json")

    def _bearer_user(self, request) -> dict | None:
        header = request.get_header("Authorization") or ""
        if not header.startswith("Bearer "):
            return None
        user = self.access_tokens.get(header.removeprefix("Bearer "))
        if user is None:
            return None
        # User data is always current, as on the real server.
        return self.user if user["userId"] == self.user["userId"] else user

    @staticmethod
    def _form(request) -> dict:
        return {k: v[0] for k, v in parse_qs(request.data.decode()).items()}

    @staticmethod
    def _error(request, status: int, body: dict, headers: dict | None = None):
        message = Message()
        message["Content-Type"] = "application/json"
        for name, value in (headers or {}).items():
            message[name] = value
        raise urllib.error.HTTPError(
            request.full_url,
            status,
            "error",
            message,
            io.BytesIO(json.dumps(body).encode()),
        )
