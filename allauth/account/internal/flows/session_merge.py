from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Iterable, Mapping

from django.conf import settings
from django.contrib.auth import SESSION_KEY
from django.contrib.auth.base_user import AbstractBaseUser
from django.core.serializers.json import DjangoJSONEncoder
from django.db import connections, router, transaction
from django.http import HttpRequest
from django.utils import timezone

from allauth.account import app_settings
from allauth.account.adapter import (
    DefaultAccountAdapter,
    get_adapter,
    is_mergeable_session_key,
)
from allauth.account.models import (
    AnonymousSession,
    LoginSession,
    SessionMergeConflict,
    SessionMigrationEntry,
)


_MISSING = object()
_SQLITE_BULK_INSERT_THRESHOLD = 1000


class SessionMergeError(RuntimeError):
    """Raised when a session merge cannot be performed safely."""


@dataclass(frozen=True)
class CapturedAnonymousSession:
    """An anonymous session snapshot taken before Django rotates the key."""

    session_key: str
    data: dict[str, Any]
    entries: list[Any]
    expires_at: datetime
    existing_pk: int | None = None
    expired: bool = False


@dataclass(frozen=True)
class SessionMergeResult:
    """Outcome of a session merge."""

    status: str
    anonymous_session: AnonymousSession | None
    login_session: LoginSession | None
    entries_count: int = 0
    migrated_count: int = 0
    unchanged_count: int = 0
    conflict_count: int = 0

    @property
    def merged(self) -> bool:
        return self.status == "merged"


@dataclass(frozen=True)
class _MergeItem:
    key: str
    value: Any
    store: bool = True
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class _ConflictDecision:
    chosen: Any
    resolution: str
    apply: bool


class _SessionSnapshot:
    def __init__(self, session) -> None:
        self.session = session
        self.key = session.session_key
        self.items = copy.deepcopy(dict(session))
        self.modified = session.modified

    def restore(self) -> None:
        self.session.clear()
        self.session.update(copy.deepcopy(self.items))
        self.session.modified = self.modified
        if hasattr(self.session, "_session_key"):
            self.session._session_key = self.key


def _session_expiry(session) -> datetime:
    now = timezone.now()
    cookie_age = getattr(settings, "SESSION_COOKIE_AGE", 60 * 60 * 24 * 14)
    try:
        if session.get_expire_at_browser_close():
            return now + timedelta(seconds=cookie_age)
        expiry = session.get_expiry_date()
    except (AttributeError, TypeError, ValueError):
        expiry = None
    if expiry is None:
        return now + timedelta(seconds=cookie_age)
    if timezone.is_naive(expiry):
        expiry = timezone.make_aware(expiry, timezone.get_current_timezone())
    return expiry


def _normalize_entry(raw_entry: Any) -> _MergeItem:
    if isinstance(raw_entry, _MergeItem):
        return raw_entry
    if isinstance(raw_entry, Mapping):
        if "key" in raw_entry:
            key = str(raw_entry["key"])
            value = raw_entry.get("value")
            metadata = {k: v for k, v in raw_entry.items() if k not in {"key", "value"}}
            store = bool(metadata.pop("store", True))
            return _MergeItem(key=key, value=value, store=store, metadata=metadata)
        if len(raw_entry) == 1:
            key, value = next(iter(raw_entry.items()))
            return _MergeItem(key=str(key), value=value)
    if isinstance(raw_entry, tuple) and len(raw_entry) == 2:
        key, value = raw_entry
        return _MergeItem(key=str(key), value=value)
    key = getattr(raw_entry, "key", None)
    if key is None:
        raise TypeError("Session merge entries need a key")
    metadata = dict(getattr(raw_entry, "metadata", {}) or {})
    store = bool(getattr(raw_entry, "store", True))
    return _MergeItem(
        key=str(key),
        value=getattr(raw_entry, "value", None),
        store=store,
        metadata=metadata,
    )


def _normalize_entries(
    raw_entries: Iterable[Any] | Mapping[str, Any]
) -> list[_MergeItem]:
    if (
        isinstance(raw_entries, list)
        and raw_entries
        and all(isinstance(entry, _MergeItem) for entry in raw_entries)
    ):
        return raw_entries
    if isinstance(raw_entries, Mapping):
        if "key" in raw_entries:
            raw_entries = [raw_entries]
        else:
            raw_entries = raw_entries.items()
    ret: list[_MergeItem] = []
    seen: dict[str, int] = {}
    for raw_entry in raw_entries:
        item = _normalize_entry(raw_entry)
        if len(item.key) > 255:
            raise SessionMergeError("Session merge entry keys are limited to 255 chars")
        if item.key in seen:
            ret[seen[item.key]] = item
        else:
            seen[item.key] = len(ret)
            ret.append(item)
    return ret


def _get_existing_anonymous_session(
    session_key: str,
) -> AnonymousSession | None:
    return (
        AnonymousSession.objects.filter(session_key=session_key)
        .only(
            "pk",
            "session_key",
            "data",
            "expires_at",
            "state",
            "login_session_id",
        )
        .first()
    )


def capture_anonymous_session(
    request: HttpRequest,
) -> CapturedAnonymousSession | None:
    """Snapshot anonymous context before ``django_login`` rotates the key."""
    if not app_settings.ANONYMOUS_SESSION_MERGE_ENABLED:
        return None
    session = request.session
    if session.get(SESSION_KEY):
        # Never move context that belongs to an already authenticated user
        # into another account during account switching.
        return None
    session_data = dict(session)
    if not session.session_key:
        if not session_data:
            return None
        # A Context is needed to key external ownership records. This initial
        # save is rolled back by Django when login itself fails.
        session.save()
    session_key = session.session_key
    if not session_key:
        return None
    existing = _get_existing_anonymous_session(session_key)
    if existing and existing.state == AnonymousSession.State.MERGED:
        return None
    expires_at = existing.expires_at if existing else _session_expiry(session)
    expired = existing is not None and expires_at <= timezone.now()
    transient = AnonymousSession(
        pk=existing.pk if existing else None,
        session_key=session_key,
        data=copy.deepcopy(session_data),
        expires_at=expires_at,
    )
    if expired:
        entries: list[_MergeItem] = []
    else:
        entries = _normalize_entries(
            get_adapter(request).get_anonymous_session_merge_entries(request, transient)
        )
    if (
        not entries
        and existing is None
        and not any(is_mergeable_session_key(key) for key in session_data)
    ):
        return None
    return CapturedAnonymousSession(
        session_key=session_key,
        data=copy.deepcopy(session_data),
        entries=entries,
        expires_at=expires_at,
        existing_pk=existing.pk if existing else None,
        expired=expired,
    )


def record_anonymous_session(
    request: HttpRequest,
    *,
    anonymous_session: AnonymousSession | None = None,
) -> AnonymousSession | None:
    """Persist or refresh the anonymous session snapshot without merging."""
    if anonymous_session is not None:
        source_key = anonymous_session.session_key
        source_data = copy.deepcopy(anonymous_session.data)
        expires_at = anonymous_session.expires_at
    else:
        session = request.session
        if not session.session_key and dict(session):
            session.save()
        source_key = session.session_key
        if not source_key:
            return None
        source_data = copy.deepcopy(dict(session))
        expires_at = _session_expiry(session)
    if not source_key or not any(is_mergeable_session_key(key) for key in source_data):
        return None
    with transaction.atomic():
        record, created = AnonymousSession.objects.get_or_create(
            session_key=source_key,
            defaults={
                "data": source_data,
                "expires_at": expires_at,
            },
        )
        if not created:
            record = AnonymousSession.objects.select_for_update().get(pk=record.pk)
            record.data = source_data
            record.expires_at = min(record.expires_at, expires_at)
            record.last_seen_at = timezone.now()
            record.save(update_fields=["data", "expires_at", "last_seen_at"])
        return record


def _normalize_resolution(
    resolution: Any,
    source_value: Any,
    target_value: Any,
) -> _ConflictDecision:
    if resolution is None:
        return _ConflictDecision(chosen=target_value, resolution="login", apply=True)
    if isinstance(resolution, bool):
        if resolution:
            return _ConflictDecision(
                chosen=source_value, resolution="anonymous", apply=True
            )
        return _ConflictDecision(chosen=target_value, resolution="login", apply=True)
    if isinstance(resolution, str):
        normalized = resolution.strip().lower()
        if normalized in {"login", "target", "keep_target", "login_wins"}:
            return _ConflictDecision(
                chosen=target_value, resolution="login", apply=True
            )
        if normalized in {
            "anonymous",
            "source",
            "keep_source",
            "anonymous_wins",
        }:
            return _ConflictDecision(
                chosen=source_value, resolution="anonymous", apply=True
            )
        if normalized in {"skip", "ignore", "manual", "unresolved"}:
            return _ConflictDecision(
                chosen=target_value, resolution="skip", apply=False
            )
    return _ConflictDecision(chosen=resolution, resolution="custom", apply=True)


def _default_conflict_mode(resolution: str) -> str:
    normalized = resolution.strip().lower()
    if normalized in {"login", "target", "keep_target", "login_wins"}:
        return "login"
    if normalized in {"anonymous", "source", "keep_source", "anonymous_wins"}:
        return "anonymous"
    if normalized in {"skip", "ignore", "manual", "unresolved"}:
        return "skip"
    return "custom"


def _json_param(value: Any) -> str | None:
    if value is None:
        return None
    return json.dumps(value, cls=DjangoJSONEncoder)


def _sqlite_bulk_create_entries(
    entry_specs: list[dict[str, Any]],
    *,
    anonymous_session_id: int,
    login_session_id: int,
    created_at: datetime,
    using: str,
) -> None:
    # SQLite is the default in the project's test matrix. ``bulk_create``
    # constructs ten thousand model instances before the insert, which makes
    # the 10k/300ms budget unnecessarily tight. The raw executemany path keeps
    # the same atomic transaction while avoiding that ORM overhead.
    table = connections[using].ops.quote_name(SessionMigrationEntry._meta.db_table)
    columns = (
        "anonymous_session_id",
        "login_session_id",
        "data_key",
        "source_value",
        "target_value",
        "resolved_value",
        "status",
        "created_at",
    )
    sql = "INSERT INTO {} ({}) VALUES ({})".format(
        table,
        ", ".join(columns),
        ", ".join(["?"] * len(columns)),
    )
    rows = [
        (
            anonymous_session_id,
            login_session_id,
            spec["key"],
            _json_param(spec["value"]),
            _json_param(spec["target_value"]),
            _json_param(spec["resolved_value"]),
            spec["status"],
            created_at,
        )
        for spec in entry_specs
    ]
    with connections[using].cursor() as cursor:
        cursor.executemany(sql, rows)


def _sqlite_bulk_create_conflicts(
    rows: list[tuple[Any, ...]],
    *,
    using: str,
) -> None:
    table = connections[using].ops.quote_name(SessionMergeConflict._meta.db_table)
    columns = (
        "entry_id",
        "source_value",
        "target_value",
        "resolution",
        "resolved_value",
        "resolved_at",
    )
    sql = "INSERT INTO {} ({}) VALUES ({})".format(
        table,
        ", ".join(columns),
        ", ".join(["?"] * len(columns)),
    )
    with connections[using].cursor() as cursor:
        cursor.executemany(sql, rows)


def merge_anonymous_session(
    request: HttpRequest,
    user: AbstractBaseUser,
    *,
    anonymous_session: AnonymousSession | str | None = None,
    login_session: LoginSession | str | None = None,
    target_data: dict[str, Any] | None = None,
) -> SessionMergeResult:
    """Atomically migrate one anonymous session into a login session.

    The caller must already have authenticated ``user``. When invoked by the
    regular login flow, this function runs in the same transaction as Django's
    login key rotation.
    """
    session_snapshot = _SessionSnapshot(request.session)
    try:
        with transaction.atomic():
            return _merge_anonymous_session(
                request,
                user,
                anonymous_session=anonymous_session,
                login_session=login_session,
                target_data=target_data,
            )
    except Exception:
        session_snapshot.restore()
        raise


def merge_captured_anonymous_session(
    request: HttpRequest,
    user: AbstractBaseUser,
    captured: CapturedAnonymousSession,
    *,
    login_session: LoginSession | str | None = None,
    target_data: dict[str, Any] | None = None,
) -> SessionMergeResult:
    """Merge a snapshot taken before the login session key rotation."""
    session_snapshot = _SessionSnapshot(request.session)
    try:
        with transaction.atomic():
            return _merge_captured_anonymous_session(
                request,
                user,
                captured,
                login_session=login_session,
                target_data=target_data,
            )
    except Exception:
        session_snapshot.restore()
        raise


def login_with_merge(
    adapter,
    request: HttpRequest,
    user: AbstractBaseUser,
    captured: CapturedAnonymousSession,
) -> SessionMergeResult:
    """Rotate to the login session and merge it in one transaction.

    Any failure restores both database rows and the in-memory session to the
    pre-login state, so a caller never observes a half-migrated login.
    """
    session_snapshot = _SessionSnapshot(request.session)
    try:
        with transaction.atomic():
            adapter.login(request, user)
            return _merge_captured_anonymous_session(
                request,
                user,
                captured,
                login_session=None,
                target_data=None,
            )
    except Exception:
        session_snapshot.restore()
        raise


def _load_captured_anonymous_session(
    request: HttpRequest,
    anonymous_session: AnonymousSession | str | None,
) -> CapturedAnonymousSession:
    if isinstance(anonymous_session, AnonymousSession):
        expires_at = anonymous_session.expires_at
        expired = expires_at <= timezone.now()
        entries: list[_MergeItem] = []
        if not expired:
            entries = _normalize_entries(
                get_adapter(request).get_anonymous_session_merge_entries(
                    request, anonymous_session
                )
            )
        return CapturedAnonymousSession(
            session_key=anonymous_session.session_key,
            data=copy.deepcopy(anonymous_session.data),
            entries=entries,
            expires_at=expires_at,
            existing_pk=anonymous_session.pk,
            expired=expired,
        )
    if isinstance(anonymous_session, str):
        record = AnonymousSession.objects.filter(session_key=anonymous_session).first()
        if record is None:
            raise SessionMergeError("Anonymous session does not exist")
        return _load_captured_anonymous_session(request, record)
    captured = capture_anonymous_session(request)
    if captured is None:
        raise SessionMergeError("No mergeable anonymous session found")
    return captured


def _merge_anonymous_session(
    request: HttpRequest,
    user: AbstractBaseUser,
    *,
    anonymous_session: AnonymousSession | str | None,
    login_session: LoginSession | str | None,
    target_data: dict[str, Any] | None,
) -> SessionMergeResult:
    captured = _load_captured_anonymous_session(request, anonymous_session)
    return _merge_captured_anonymous_session(
        request,
        user,
        captured,
        login_session=login_session,
        target_data=target_data,
    )


def _get_locked_anonymous_session(
    captured: CapturedAnonymousSession,
) -> tuple[AnonymousSession, bool]:
    if captured.existing_pk is not None:
        record = AnonymousSession.objects.select_for_update().get(
            pk=captured.existing_pk
        )
        return record, False
    record, created = AnonymousSession.objects.get_or_create(
        session_key=captured.session_key,
        defaults={
            "data": copy.deepcopy(captured.data),
            "expires_at": captured.expires_at,
        },
    )
    if not created:
        record = AnonymousSession.objects.select_for_update().get(pk=record.pk)
    return record, created


def _get_locked_login_session(
    request: HttpRequest,
    user: AbstractBaseUser,
    login_session: LoginSession | str | None,
    captured: CapturedAnonymousSession,
    target_data: dict[str, Any] | None,
) -> tuple[LoginSession, bool]:
    if isinstance(login_session, LoginSession):
        record = LoginSession.objects.select_for_update().get(pk=login_session.pk)
        if record.user_id != user.pk:
            raise SessionMergeError("Login session belongs to another user")
        return record, False
    if isinstance(login_session, str):
        session_key = login_session
    else:
        session_key = request.session.session_key or captured.session_key
    if not session_key:
        raise SessionMergeError("No login session key available")
    record, created = LoginSession.objects.get_or_create(
        session_key=session_key,
        defaults={
            "user": user,
            "data": copy.deepcopy(target_data or {}),
        },
    )
    if not created:
        record = LoginSession.objects.select_for_update().get(pk=record.pk)
        if record.user_id != user.pk:
            raise SessionMergeError("Login session belongs to another user")
    return record, created


def _merge_captured_anonymous_session(
    request: HttpRequest,
    user: AbstractBaseUser,
    captured: CapturedAnonymousSession,
    *,
    login_session: LoginSession | str | None,
    target_data: dict[str, Any] | None,
) -> SessionMergeResult:
    now = timezone.now()
    anonymous, created = _get_locked_anonymous_session(captured)
    login, login_created = _get_locked_login_session(
        request, user, login_session, captured, target_data
    )
    if anonymous.state == AnonymousSession.State.MERGED:
        return SessionMergeResult(
            status="already_merged",
            anonymous_session=anonymous,
            login_session=anonymous.login_session or login,
        )
    if anonymous.login_session_id and anonymous.login_session_id != login.pk:
        raise SessionMergeError("Anonymous session was already merged elsewhere")
    expires_at = min(anonymous.expires_at, captured.expires_at or anonymous.expires_at)
    if captured.expired or expires_at <= now:
        anonymous.state = AnonymousSession.State.EXPIRED
        anonymous.login_session = login
        anonymous.last_seen_at = now
        if created:
            anonymous.data = copy.deepcopy(captured.data)
        anonymous.save(
            update_fields=[
                "state",
                "login_session",
                "last_seen_at",
                "data",
            ]
        )
        return SessionMergeResult(
            status="expired",
            anonymous_session=anonymous,
            login_session=login,
        )

    entries = _normalize_entries(captured.entries)
    source_keys = {entry.key for entry in entries}
    adapter = get_adapter(request)
    if target_data is None:
        target_data = adapter.get_login_session_merge_target(
            request, user, login, source_keys
        )
    target_data = dict(target_data or {})

    resolved_data = dict(target_data)
    entry_specs: list[dict[str, Any]] = []
    conflict_specs: list[tuple[int, dict[str, Any]]] = []
    migrated_count = 0
    unchanged_count = 0
    conflict_count = 0
    resolve_conflict = adapter.resolve_session_merge_conflict
    default_resolution = (
        app_settings.ANONYMOUS_SESSION_CONFLICT_RESOLUTION
        if getattr(resolve_conflict, "__func__", None)
        is DefaultAccountAdapter.resolve_session_merge_conflict
        else None
    )
    default_conflict_mode = (
        _default_conflict_mode(default_resolution)
        if default_resolution is not None
        else None
    )
    for index, entry in enumerate(entries):
        target_value = target_data.get(entry.key, _MISSING)
        entry_data = {
            "key": entry.key,
            "value": entry.value,
            "store": entry.store,
            **entry.metadata,
        }
        if target_value is _MISSING:
            status = SessionMigrationEntry.Status.MIGRATED
            resolved = entry.value
            resolved_data[entry.key] = resolved
            migrated_count += 1
        elif target_value == entry.value:
            status = SessionMigrationEntry.Status.UNCHANGED
            resolved = target_value
            resolved_data[entry.key] = resolved
            unchanged_count += 1
        else:
            status = SessionMigrationEntry.Status.CONFLICT
            if default_conflict_mode == "login":
                decision = _ConflictDecision(
                    chosen=target_value, resolution="login", apply=True
                )
            elif default_conflict_mode == "anonymous":
                decision = _ConflictDecision(
                    chosen=entry.value, resolution="anonymous", apply=True
                )
            elif default_conflict_mode == "skip":
                decision = _ConflictDecision(
                    chosen=target_value, resolution="skip", apply=False
                )
            elif default_resolution is not None:
                decision = _normalize_resolution(
                    default_resolution, entry.value, target_value
                )
            else:
                decision = _normalize_resolution(
                    resolve_conflict(request, user, entry_data, target_value),
                    entry.value,
                    target_value,
                )
            resolved = decision.chosen
            resolved_data[entry.key] = resolved
            conflict_count += 1
            conflict_specs.append(
                (
                    index,
                    {
                        "source_value": entry.value,
                        "target_value": target_value,
                        "resolution": decision.resolution,
                        "resolved_value": resolved,
                        "resolved_at": now,
                    },
                )
            )
            if not decision.apply:
                # Keep the existing target in the live session.
                resolved = target_value
        entry_data.update(
            {
                "target_value": (None if target_value is _MISSING else target_value),
                "resolved_value": resolved,
                "status": status,
            }
        )
        entry_specs.append(entry_data)

    session_updates = {}
    for entry in entries:
        if not entry.store:
            continue
        value = resolved_data.get(entry.key, _MISSING)
        if value is not _MISSING:
            session_updates[entry.key] = value
    if session_updates:
        request.session.update(session_updates)
        request.session.save()

    using = router.db_for_write(SessionMigrationEntry) or "default"
    entry_models: list[SessionMigrationEntry] | None = None
    if entry_specs:
        if (
            connections[using].vendor == "sqlite"
            and len(entry_specs) >= _SQLITE_BULK_INSERT_THRESHOLD
        ):
            _sqlite_bulk_create_entries(
                entry_specs,
                anonymous_session_id=anonymous.pk,
                login_session_id=login.pk,
                created_at=now,
                using=using,
            )
        else:
            entry_models = [
                SessionMigrationEntry(
                    anonymous_session_id=anonymous.pk,
                    login_session_id=login.pk,
                    data_key=spec["key"],
                    source_value=spec["value"],
                    target_value=spec["target_value"],
                    resolved_value=spec["resolved_value"],
                    status=spec["status"],
                    created_at=now,
                )
                for spec in entry_specs
            ]
            SessionMigrationEntry.objects.using(using).bulk_create(
                entry_models, batch_size=10_000
            )
    if conflict_specs:
        if entry_models is not None and all(
            entry_models[index].pk is not None for index, _ in conflict_specs
        ):
            conflict_entry_ids = [entry_models[index].pk for index, _ in conflict_specs]
        else:
            entry_pks = dict(
                SessionMigrationEntry.objects.using(using)
                .filter(anonymous_session=anonymous, login_session=login)
                .values_list("data_key", "pk")
            )
            conflict_entry_ids = [
                entry_pks[entry_specs[index]["key"]] for index, _ in conflict_specs
            ]
        if (
            connections[using].vendor == "sqlite"
            and len(conflict_specs) >= _SQLITE_BULK_INSERT_THRESHOLD
        ):
            conflict_rows = [
                (
                    entry_id,
                    _json_param(spec["source_value"]),
                    _json_param(spec["target_value"]),
                    spec["resolution"],
                    _json_param(spec["resolved_value"]),
                    spec["resolved_at"],
                )
                for entry_id, (_, spec) in zip(
                    conflict_entry_ids, conflict_specs, strict=True
                )
            ]
            _sqlite_bulk_create_conflicts(conflict_rows, using=using)
        else:
            SessionMergeConflict.objects.using(using).bulk_create(
                [
                    SessionMergeConflict(
                        entry_id=entry_id,
                        source_value=spec["source_value"],
                        target_value=spec["target_value"],
                        resolution=spec["resolution"],
                        resolved_value=spec["resolved_value"],
                        resolved_at=spec["resolved_at"],
                    )
                    for entry_id, (_, spec) in zip(
                        conflict_entry_ids, conflict_specs, strict=True
                    )
                ],
                batch_size=10_000,
            )

    adapter.migrate_anonymous_session_entries(request, user, login, entry_specs)
    adapter.recalculate_session_permissions(request, user, entry_specs)

    anonymous.data = captured.data
    anonymous.expires_at = expires_at
    anonymous.last_seen_at = now
    anonymous.merged_at = now
    anonymous.state = AnonymousSession.State.MERGED
    anonymous.login_session = login
    anonymous.save(
        update_fields=[
            "data",
            "expires_at",
            "last_seen_at",
            "merged_at",
            "state",
            "login_session",
        ]
    )
    login.data = resolved_data
    login.last_seen_at = now
    login.merged_at = now
    login.save(update_fields=["data", "last_seen_at", "merged_at"])
    return SessionMergeResult(
        status="merged",
        anonymous_session=anonymous,
        login_session=login,
        entries_count=len(entries),
        migrated_count=migrated_count,
        unchanged_count=unchanged_count,
        conflict_count=conflict_count,
    )
