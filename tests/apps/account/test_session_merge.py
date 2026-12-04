import time
from datetime import timedelta
from http import HTTPStatus

from django.contrib.auth import SESSION_KEY
from django.test import Client
from django.urls import reverse
from django.utils import timezone

import pytest

from allauth.account.adapter import DefaultAccountAdapter
from allauth.account.models import (
    AnonymousSession,
    LoginSession,
    SessionMergeConflict,
    SessionMigrationEntry,
)
from allauth.account.session_merge import merge_anonymous_session


class FailingSessionMergeAdapter(DefaultAccountAdapter):
    def migrate_anonymous_session_entries(self, request, user, login_session, entries):
        raise RuntimeError("migration failed")


class ManySessionMergeEntriesAdapter(DefaultAccountAdapter):
    def get_anonymous_session_merge_entries(self, request, anonymous_session):
        return [{"key": f"item-{index}", "value": index} for index in range(10_000)]


class ManyConflictSessionMergeAdapter(DefaultAccountAdapter):
    def get_anonymous_session_merge_entries(self, request, anonymous_session):
        return [
            {"key": f"item-{index}", "value": f"anonymous-{index}"}
            for index in range(10_000)
        ]


class AnonymousWinsSessionMergeAdapter(DefaultAccountAdapter):
    def resolve_session_merge_conflict(self, request, user, entry, target_value):
        return "anonymous"


def _create_login_session(request, user, data=None):
    if not request.session.session_key:
        request.session.save()
    return LoginSession.objects.create(
        user=user,
        session_key=request.session.session_key,
        data=data or {},
    )


def test_login_merges_anonymous_session(client, user, user_password):
    session = client.session
    session["cart"] = {"sku": "abc", "quantity": 2}
    session.save()
    anonymous_key = session.session_key

    response = client.post(
        reverse("account_login"),
        {"login": user.username, "password": user_password},
    )

    assert response.status_code == HTTPStatus.FOUND
    login_key = client.session.session_key
    assert login_key != anonymous_key
    anonymous = AnonymousSession.objects.get(session_key=anonymous_key)
    assert anonymous.state == AnonymousSession.State.MERGED
    assert anonymous.login_session is not None
    assert anonymous.login_session.user == user
    assert anonymous.login_session.session_key == login_key
    entry = SessionMigrationEntry.objects.get(
        anonymous_session=anonymous, login_session=anonymous.login_session
    )
    assert entry.data_key == "cart"
    assert entry.status == SessionMigrationEntry.Status.MIGRATED
    assert SessionMergeConflict.objects.count() == 0
    assert client.session["cart"] == {"sku": "abc", "quantity": 2}
    assert anonymous.login_session.data["cart"] == {
        "sku": "abc",
        "quantity": 2,
    }


def test_conflict_is_recorded_and_defaults_to_login(request_factory, user):
    request = request_factory.get("/")
    login_session = _create_login_session(
        request, user, data={"cart": {"sku": "target"}}
    )
    anonymous = AnonymousSession.objects.create(
        session_key="anonymous-key",
        data={"cart": {"sku": "anonymous"}},
        expires_at=timezone.now() + timedelta(days=1),
    )

    result = merge_anonymous_session(
        request,
        user,
        anonymous_session=anonymous,
        login_session=login_session,
    )

    assert result.merged
    assert result.conflict_count == 1
    conflict = SessionMergeConflict.objects.get()
    assert conflict.source_value == {"sku": "anonymous"}
    assert conflict.target_value == {"sku": "target"}
    assert conflict.resolution == "login"
    assert conflict.resolved_value == {"sku": "target"}
    assert request.session["cart"] == {"sku": "target"}
    anonymous.refresh_from_db()
    assert anonymous.state == AnonymousSession.State.MERGED


def test_adapter_can_resolve_conflict_to_anonymous(settings, request_factory, user):
    settings.ACCOUNT_ADAPTER = (
        "tests.apps.account.test_session_merge.AnonymousWinsSessionMergeAdapter"
    )
    request = request_factory.get("/")
    login_session = _create_login_session(
        request, user, data={"cart": {"sku": "target"}}
    )
    anonymous = AnonymousSession.objects.create(
        session_key="adapter-conflict-anonymous-key",
        data={"cart": {"sku": "anonymous"}},
        expires_at=timezone.now() + timedelta(days=1),
    )

    merge_anonymous_session(
        request,
        user,
        anonymous_session=anonymous,
        login_session=login_session,
    )

    conflict = SessionMergeConflict.objects.get()
    assert conflict.resolution == "anonymous"
    assert request.session["cart"] == {"sku": "anonymous"}
    login_session.refresh_from_db()
    assert login_session.data["cart"] == {"sku": "anonymous"}


def test_expired_anonymous_session_is_not_migrated(request_factory, user):
    request = request_factory.get("/")
    login_session = _create_login_session(request, user)
    anonymous = AnonymousSession.objects.create(
        session_key="expired-anonymous-key",
        data={"cart": {"sku": "expired"}},
        expires_at=timezone.now() - timedelta(seconds=1),
    )

    result = merge_anonymous_session(
        request,
        user,
        anonymous_session=anonymous,
        login_session=login_session,
    )

    assert result.status == "expired"
    anonymous.refresh_from_db()
    assert anonymous.state == AnonymousSession.State.EXPIRED
    assert anonymous.login_session == login_session
    assert not SessionMigrationEntry.objects.exists()
    assert not SessionMergeConflict.objects.exists()
    assert "cart" not in request.session


def test_expired_anonymous_session_does_not_block_login(client, user, user_password):
    session = client.session
    session["cart"] = "expired"
    session.save()
    anonymous_key = session.session_key
    AnonymousSession.objects.create(
        session_key=anonymous_key,
        data={"cart": "expired"},
        expires_at=timezone.now() - timedelta(seconds=1),
    )

    response = client.post(
        reverse("account_login"),
        {"login": user.username, "password": user_password},
    )

    assert response.status_code == HTTPStatus.FOUND
    anonymous = AnonymousSession.objects.get(session_key=anonymous_key)
    assert anonymous.state == AnonymousSession.State.EXPIRED
    assert not SessionMigrationEntry.objects.exists()


def test_two_anonymous_sessions_merge_to_same_account(request_factory, user):
    request = request_factory.get("/")
    login_session = _create_login_session(request, user)
    first = AnonymousSession.objects.create(
        session_key="anonymous-one",
        data={"cart-one": {"sku": "one"}},
        expires_at=timezone.now() + timedelta(days=1),
    )
    second = AnonymousSession.objects.create(
        session_key="anonymous-two",
        data={"cart-two": {"sku": "two"}},
        expires_at=timezone.now() + timedelta(days=1),
    )

    first_result = merge_anonymous_session(
        request,
        user,
        anonymous_session=first,
        login_session=login_session,
    )
    second_result = merge_anonymous_session(
        request,
        user,
        anonymous_session=second,
        login_session=login_session,
    )

    assert first_result.merged
    assert second_result.merged
    first.refresh_from_db()
    second.refresh_from_db()
    assert first.login_session == second.login_session == login_session
    assert login_session.anonymous_sessions.count() == 2
    assert login_session.migration_entries.count() == 2
    assert request.session["cart-one"] == {"sku": "one"}
    assert request.session["cart-two"] == {"sku": "two"}


def test_two_browsers_merge_anonymous_sessions_into_same_account(
    client, user, user_password
):
    other_client = Client()
    anonymous_keys = []
    for browser, item in ((client, "one"), (other_client, "two")):
        session = browser.session
        session[f"cart-{item}"] = item
        session.save()
        anonymous_keys.append(session.session_key)

    for browser in (client, other_client):
        response = browser.post(
            reverse("account_login"),
            {"login": user.username, "password": user_password},
        )
        assert response.status_code == HTTPStatus.FOUND

    anonymous_sessions = AnonymousSession.objects.filter(session_key__in=anonymous_keys)
    assert anonymous_sessions.count() == 2
    assert all(
        anonymous.login_session.user_id == user.pk for anonymous in anonymous_sessions
    )
    assert LoginSession.objects.filter(user=user).count() == 2
    assert SessionMigrationEntry.objects.count() == 2


def test_authenticated_session_is_not_moved_to_another_account(
    settings, client, user, user_factory, user_password
):
    settings.ACCOUNT_AUTHENTICATED_LOGIN_REDIRECTS = False
    client.force_login(user)
    session = client.session
    session["cart"] = "first-account"
    session.save()
    first_key = session.session_key
    other_user = user_factory()

    response = client.post(
        reverse("account_login"),
        {"login": other_user.username, "password": user_password},
    )

    assert response.status_code == HTTPStatus.FOUND
    assert AnonymousSession.objects.count() == 0
    assert SessionMigrationEntry.objects.count() == 0
    assert "cart" not in client.session
    assert client.session.session_key != first_key


def test_midway_failure_rolls_back_merge(settings, request_factory, user):
    settings.ACCOUNT_ADAPTER = (
        "tests.apps.account.test_session_merge.FailingSessionMergeAdapter"
    )
    request = request_factory.get("/")
    login_session = _create_login_session(request, user, data={"target": "unchanged"})
    anonymous = AnonymousSession.objects.create(
        session_key="failing-anonymous-key",
        data={"cart": "anonymous"},
        expires_at=timezone.now() + timedelta(days=1),
    )

    with pytest.raises(RuntimeError, match="migration failed"):
        merge_anonymous_session(
            request,
            user,
            anonymous_session=anonymous,
            login_session=login_session,
        )

    anonymous.refresh_from_db()
    login_session.refresh_from_db()
    assert anonymous.state == AnonymousSession.State.PENDING
    assert anonymous.login_session is None
    assert login_session.data == {"target": "unchanged"}
    assert not SessionMigrationEntry.objects.exists()
    assert not SessionMergeConflict.objects.exists()
    assert "cart" not in request.session


def test_midway_login_failure_does_not_complete_login(
    settings, client, user, user_password
):
    settings.ACCOUNT_ADAPTER = (
        "tests.apps.account.test_session_merge.FailingSessionMergeAdapter"
    )
    session = client.session
    session["cart"] = "anonymous"
    session.save()

    with pytest.raises(RuntimeError, match="migration failed"):
        client.post(
            reverse("account_login"),
            {"login": user.username, "password": user_password},
        )

    assert SESSION_KEY not in client.session
    assert client.session["cart"] == "anonymous"
    assert not SessionMigrationEntry.objects.exists()
    assert not SessionMergeConflict.objects.exists()
    assert (
        AnonymousSession.objects.filter(state=AnonymousSession.State.MERGED).count()
        == 0
    )


def test_empty_conflict_list_is_supported(request_factory, user):
    request = request_factory.get("/")
    login_session = _create_login_session(request, user)
    anonymous = AnonymousSession.objects.create(
        session_key="clean-anonymous-key",
        data={"cart": "clean", "wishlist": "clean"},
        expires_at=timezone.now() + timedelta(days=1),
    )

    result = merge_anonymous_session(
        request,
        user,
        anonymous_session=anonymous,
        login_session=login_session,
    )

    assert result.merged
    assert result.entries_count == 2
    assert result.migrated_count == 2
    assert result.conflict_count == 0
    assert SessionMigrationEntry.objects.count() == 2
    assert not SessionMergeConflict.objects.exists()


def test_permissions_are_recalculated_after_merge(request_factory, user):
    request = request_factory.get("/")
    login_session = _create_login_session(request, user)
    anonymous = AnonymousSession.objects.create(
        session_key="permission-anonymous-key",
        data={"cart": "permission"},
        expires_at=timezone.now() + timedelta(days=1),
    )
    user._perm_cache = {"old": True}
    user._group_perm_cache = {"old": True}

    merge_anonymous_session(
        request,
        user,
        anonymous_session=anonymous,
        login_session=login_session,
    )

    assert not hasattr(user, "_perm_cache")
    assert not hasattr(user, "_group_perm_cache")


def test_ten_thousand_entries_merge_within_budget(settings, request_factory, user):
    settings.ACCOUNT_ADAPTER = (
        "tests.apps.account.test_session_merge.ManySessionMergeEntriesAdapter"
    )
    request = request_factory.get("/")
    login_session = _create_login_session(request, user)
    anonymous = AnonymousSession.objects.create(
        session_key="large-anonymous-key",
        data={},
        expires_at=timezone.now() + timedelta(days=1),
    )

    started = time.perf_counter()
    result = merge_anonymous_session(
        request,
        user,
        anonymous_session=anonymous,
        login_session=login_session,
    )
    elapsed = time.perf_counter() - started

    assert result.merged
    assert result.entries_count == 10_000
    assert SessionMigrationEntry.objects.count() == 10_000
    assert SessionMergeConflict.objects.count() == 0
    assert elapsed < 0.3


def test_ten_thousand_conflicts_merge_within_budget(settings, request_factory, user):
    settings.ACCOUNT_ADAPTER = (
        "tests.apps.account.test_session_merge.ManyConflictSessionMergeAdapter"
    )
    request = request_factory.get("/")
    login_session = _create_login_session(
        request,
        user,
        data={f"item-{index}": f"login-{index}" for index in range(10_000)},
    )
    anonymous = AnonymousSession.objects.create(
        session_key="many-conflict-anonymous-key",
        data={},
        expires_at=timezone.now() + timedelta(days=1),
    )

    started = time.perf_counter()
    result = merge_anonymous_session(
        request,
        user,
        anonymous_session=anonymous,
        login_session=login_session,
    )
    elapsed = time.perf_counter() - started

    assert result.merged
    assert result.entries_count == 10_000
    assert result.conflict_count == 10_000
    assert SessionMergeConflict.objects.count() == 10_000
    assert elapsed < 0.3


def test_default_adapter_has_merge_hooks():
    adapter = DefaultAccountAdapter()
    assert hasattr(adapter, "get_anonymous_session_merge_entries")
    assert hasattr(adapter, "migrate_anonymous_session_entries")
    assert hasattr(adapter, "recalculate_session_permissions")
