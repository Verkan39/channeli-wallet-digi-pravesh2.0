"""Person attributes from Channel i (Omniport OAuth).

Channel i is read at two moments only:

1. at sign-in, with the access token from the authorisation code;
2. when a credential is about to be issued (in practice, renewal) and the
   stored snapshot is older than CHANNELI_DATA_MAX_AGE_HOURS, with the stored
   refresh token.

Between those moments the issuer works from the encrypted snapshot, so a sync
or the daily eligibility check never contacts Channel i and never sees
changes. If Channel i refuses the refresh token, the person is marked as
needing to sign in again; nothing is issued from old data, and credentials
already issued stay valid until they expire.

The mapping from user data to `PersonAttributes` is defensive: Channel i
documents the response only by example, so a missing or malformed section
means "no such record", never an error.
"""

from __future__ import annotations

import logging
from dataclasses import asdict
from datetime import datetime, timedelta

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from issuer.identity import channeli, token_crypto
from issuer.identity.models import ChanneliAccount
from issuer.identity.models import Person as WalletPerson

from .base import (
    PersonAttributes,
    ResidenceRecord,
    RoleRecord,
    SignInRequired,
    SourceUnavailable,
    StaffRecord,
    StudentRecord,
)

logger = logging.getLogger(__name__)

# Use a cached access token only if it is valid for at least this long.
_ACCESS_TOKEN_MARGIN = timedelta(minutes=5)


# --- Mapping -----------------------------------------------------------------


def subject_from_user_data(data: dict) -> str:
    """The stable Channel i account id (`userId`) as the sign-in subject."""
    user_id = data.get("userId")
    if isinstance(user_id, bool) or not isinstance(user_id, int | str):
        raise ValueError("Channel i user data has no userId.")
    subject = str(user_id).strip()
    if not subject.isdigit():
        raise ValueError("Channel i userId is not numeric.")
    return subject


def attributes_from_user_data(data: dict, photo: bytes | None) -> PersonAttributes:
    person = _dict(data.get("person"))
    return PersonAttributes(
        subject=subject_from_user_data(data),
        full_name=_text(person.get("fullName"))
        or _text(person.get("shortName"))
        or _text(data.get("username")),
        roles=_roles(person.get("roles")),
        student=_student(_dict(data.get("student"))),
        staff=_staff(_dict(data.get("facultyMember"))),
        residence=_residence(_dict(data.get("residentialInformation"))),
        username=_text(data.get("username")),
        photo=photo,
    )


def display_picture_url(data: dict) -> str | None:
    return _text(_dict(data.get("person")).get("displayPicture")) or None


def field_paths(value: object, prefix: str = "") -> list[str]:
    """Key paths in user data, without values (for the one-off mapping check)."""
    if isinstance(value, dict):
        paths = []
        for key, child in value.items():
            paths.extend(field_paths(child, f"{prefix}.{key}" if prefix else key))
        return paths or [prefix]
    if isinstance(value, list):
        return field_paths(value[0], f"{prefix}[]") if value else [f"{prefix}[]"]
    return [f"{prefix}:{type(value).__name__}"]


def _roles(value: object) -> tuple[RoleRecord, ...]:
    roles = []
    for item in value if isinstance(value, list) else []:
        item = _dict(item)
        role = _text(item.get("role"))
        # Channel i sends "ActiveStatus.IS_ACTIVE"; the issuer uses "IS_ACTIVE".
        status = _text(item.get("activeStatus")).rsplit(".", 1)[-1]
        if role and status:
            roles.append(RoleRecord(role=role, active_status=status))
    return tuple(roles)


def _student(student: dict) -> StudentRecord | None:
    if not student:
        return None
    record = {
        "enrolment_number": _field(student, "enrolmentNumber"),
        "degree": _field(student, "branch.degree.name"),
        "branch": _field(student, "branch.name"),
        "department": _field(student, "branch.department.name"),
    }
    paths = {
        "enrolment_number": "student.enrolmentNumber",
        "degree": "student.branch.degree.name",
        "branch": "student.branch.name",
        "department": "student.branch.department.name",
    }
    problems = [paths[key] for key, value in record.items() if not value]
    year = _year(student.get("currentYear"))
    if year is None:
        # The type only, never the value.
        raw = student.get("currentYear")
        problems.append(f"student.currentYear ({type(raw).__name__})")
    if problems:
        logger.warning(
            "Channel i student record is incomplete; no Student ID. "
            "Missing or unusable: %s",
            ", ".join(problems),
        )
        return None
    return StudentRecord(current_year=year, **record)


def _year(value: object) -> int | None:
    """Year of study 1-6, as a number or a string of digits."""
    if isinstance(value, bool):
        return None
    if isinstance(value, str) and value.strip().isdigit():
        value = int(value.strip())
    return value if isinstance(value, int) and 1 <= value <= 6 else None


def _staff(faculty: dict) -> tuple[StaffRecord, ...]:
    if not faculty:
        return ()
    department = _field(faculty, "department.name")
    designation = _field(faculty, "designation")
    if not department or not designation:
        logger.warning("Channel i faculty record is incomplete; no staff ID.")
        return ()
    return (
        StaffRecord(
            role="FacultyMember", department=department, designation=designation
        ),
    )


def _residence(info: dict) -> ResidenceRecord | None:
    hostel = _field(info, "residence.name")
    room = _field(info, "roomNumber")
    if not hostel or not room:
        return None
    return ResidenceRecord(hostel_name=hostel, room_number=room)


def _field(record: dict, path: str) -> str:
    """Text at a scoped field path such as `branch.degree.name`.

    Omniport's docs show nested objects (`{"branch": {"degree": {"name"}}}`),
    but channeli.in sends related fields flattened, with spaces in the key
    (`{"branch degree name": ...}`). Both are accepted: the nested path, the
    fully flat key, and any mix of the two.
    """
    parts = path.split(".")
    for split in range(len(parts), 0, -1):
        key = " ".join(parts[:split])
        if key in record:
            rest = ".".join(parts[split:])
            value = record[key]
            if not rest:
                return _text(value)
            found = _field(_dict(value), rest)
            if found:
                return found
    return ""


def _dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _text(value: object) -> str:
    if isinstance(value, bool) or not isinstance(value, str | int):
        return ""
    return str(value).strip()


# --- Snapshot storage --------------------------------------------------------


def _encode_snapshot(attributes: PersonAttributes) -> bytes:
    data = asdict(attributes)
    data.pop("photo")
    return token_crypto.encrypt_json(data)


def _decode_snapshot(account: ChanneliAccount) -> PersonAttributes:
    data = token_crypto.decrypt_json(account.snapshot)
    photo = token_crypto.decrypt(account.photo) if account.photo else None
    return PersonAttributes(
        subject=data["subject"],
        full_name=data["full_name"],
        roles=tuple(RoleRecord(**r) for r in data["roles"]),
        student=StudentRecord(**data["student"]) if data["student"] else None,
        staff=tuple(StaffRecord(**s) for s in data["staff"]),
        residence=ResidenceRecord(**data["residence"]) if data["residence"] else None,
        username=data.get("username", ""),
        photo=photo,
    )


def _store_tokens(
    account: ChanneliAccount, tokens: channeli.TokenSet, now: datetime
) -> None:
    account.refresh_token = token_crypto.encrypt_text(tokens.refresh_token)
    account.access_token = token_crypto.encrypt_text(tokens.access_token)
    account.access_expires_at = now + timedelta(seconds=tokens.expires_in)


def _store_data(
    account: ChanneliAccount, attributes: PersonAttributes, now: datetime
) -> None:
    account.snapshot = _encode_snapshot(attributes)
    account.photo = token_crypto.encrypt(attributes.photo) if attributes.photo else None
    account.fetched_at = now
    account.sign_in_required_at = None


def read_person(access_token: str) -> PersonAttributes:
    """Reads user data and the display picture with an access token."""
    data = channeli.user_data(access_token)
    if settings.CHANNELI_LOG_FIELD_NAMES:
        logger.info("Channel i user data fields: %s", ", ".join(field_paths(data)))
    url = display_picture_url(data)
    photo = channeli.display_picture(url, access_token) if url else None
    try:
        return attributes_from_user_data(data, photo)
    except ValueError as exc:
        raise SourceUnavailable(str(exc)) from exc


def save_sign_in(
    person: WalletPerson,
    tokens: channeli.TokenSet,
    attributes: PersonAttributes,
    now: datetime | None = None,
) -> None:
    """Stores a fresh sign-in; an earlier grant is revoked at Channel i."""
    now = now or timezone.now()
    with transaction.atomic():
        account = (
            ChanneliAccount.objects.select_for_update().filter(person=person).first()
        )
        previous = _decrypt_token(account.refresh_token) if account else None
        account = account or ChanneliAccount(person=person)
        _store_tokens(account, tokens, now)
        _store_data(account, attributes, now)
        account.save()
    if previous and previous != tokens.refresh_token:
        _revoke_quietly(previous)


def forget_grant(person: WalletPerson) -> None:
    """Revokes and deletes the stored tokens (sign-out). The snapshot stays,
    so credentials already issued are judged as before, never as
    "eligible for nothing"."""
    with transaction.atomic():
        account = (
            ChanneliAccount.objects.select_for_update().filter(person=person).first()
        )
        if account is None or not account.has_grant:
            return
        refresh_token = _decrypt_token(account.refresh_token)
        account.refresh_token = account.access_token = account.access_expires_at = None
        account.save(
            update_fields=[
                "refresh_token",
                "access_token",
                "access_expires_at",
                "updated_at",
            ]
        )
    if refresh_token:
        _revoke_quietly(refresh_token)


def _decrypt_token(token: bytes | None) -> str | None:
    if token is None:
        return None
    try:
        return token_crypto.decrypt_text(token)
    except token_crypto.DecryptionError:
        return None


def _revoke_quietly(refresh_token: str) -> None:
    try:
        channeli.revoke(refresh_token)
    except channeli.ChanneliError:
        logger.warning("Could not revoke an old Channel i grant; it was deleted here.")


# --- Data source -------------------------------------------------------------


class ChanneliDataSource:
    def get_person(self, subject: str) -> PersonAttributes | None:
        account = _account(subject)
        if account is None:
            return None
        try:
            return _decode_snapshot(account)
        except token_crypto.DecryptionError as exc:
            raise SourceUnavailable("Stored Channel i data is unreadable.") from exc

    def list_subjects(self) -> list[tuple[str, str]]:
        return []  # people appear by signing in, not from a list

    def is_fresh(self, subject: str, now: datetime) -> bool:
        account = _account(subject)
        return account is not None and now - account.fetched_at <= _max_age()

    def sign_in_required(self, subject: str) -> bool:
        account = _account(subject)
        if account is None:
            return False
        if account.sign_in_required_at is not None:
            return True
        try:
            token_crypto.decrypt(account.snapshot)
        except token_crypto.DecryptionError:
            # TOKEN_ENCRYPTION_KEY was lost or changed: signing in again
            # replaces the unreadable data.
            return True
        return False

    def refresh(self, subject: str, now: datetime) -> None:
        """Brings the snapshot up to date if it is older than the maximum age.

        Must be called outside any transaction: the rotated refresh token is
        committed before user data is read, so a failure after that point can
        never lose it. Raises SignInRequired or SourceUnavailable.
        """
        # Decisions are committed before raising: an exception inside
        # transaction.atomic() would roll back a rotated token or the
        # "sign in required" mark.
        with transaction.atomic():
            account = _account(subject, lock=True)
            if account is None:
                failure: Exception | None = SignInRequired("No Channel i sign-in.")
            elif now - account.fetched_at <= _max_age():
                return
            else:
                access_token, failure = self._usable_access_token(account, now)
        if failure is not None:
            raise failure
        try:
            attributes = read_person(access_token)
        except channeli.GrantInvalid as exc:
            self._require_sign_in(subject, now)
            raise SignInRequired("Channel i refused the access token.") from exc
        except channeli.ChanneliUnavailable as exc:
            raise SourceUnavailable(exc.reason) from exc
        if attributes.subject != subject:
            raise SourceUnavailable("Channel i returned a different person.")
        with transaction.atomic():
            account = _account(subject, lock=True)
            _store_data(account, attributes, now)
            account.save()

    def _usable_access_token(
        self, account: ChanneliAccount, now: datetime
    ) -> tuple[str | None, Exception | None]:
        """Call holding the account lock; returns (token, None) or
        (None, the exception to raise after committing)."""
        if (
            account.access_token is not None
            and account.access_expires_at is not None
            and account.access_expires_at - now > _ACCESS_TOKEN_MARGIN
        ):
            token = _decrypt_token(account.access_token)
            if token:
                return token, None
        refresh_token = _decrypt_token(account.refresh_token)
        if not refresh_token:
            self._mark_sign_in_required(account, now)
            return None, SignInRequired("No usable Channel i refresh token.")
        try:
            tokens = channeli.refresh(refresh_token)
        except channeli.GrantInvalid:
            self._mark_sign_in_required(account, now)
            return None, SignInRequired("Channel i refused the refresh token.")
        except channeli.ChanneliUnavailable as exc:
            return None, SourceUnavailable(exc.reason)
        _store_tokens(account, tokens, now)
        account.save(
            update_fields=[
                "refresh_token",
                "access_token",
                "access_expires_at",
                "updated_at",
            ]
        )
        return tokens.access_token, None

    def _require_sign_in(self, subject: str, now: datetime) -> None:
        with transaction.atomic():
            account = _account(subject, lock=True)
            if account is not None:
                self._mark_sign_in_required(account, now)

    @staticmethod
    def _mark_sign_in_required(account: ChanneliAccount, now: datetime) -> None:
        account.refresh_token = account.access_token = account.access_expires_at = None
        account.sign_in_required_at = now
        account.save(
            update_fields=[
                "refresh_token",
                "access_token",
                "access_expires_at",
                "sign_in_required_at",
                "updated_at",
            ]
        )


def _account(subject: str, *, lock: bool = False) -> ChanneliAccount | None:
    queryset = ChanneliAccount.objects.filter(person__channel_i_subject=subject)
    if lock:
        queryset = queryset.select_for_update()
    return queryset.first()


def _max_age() -> timedelta:
    return timedelta(hours=settings.CHANNELI_DATA_MAX_AGE_HOURS)
