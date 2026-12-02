from django.contrib.auth import get_user_model
from django.urls import reverse

import pytest

from allauth.account.models import EmailAddress
from allauth.socialaccount.adapter import DefaultSocialAccountAdapter, get_adapter
from allauth.socialaccount.internal.flows.merge import MergeDecision
from allauth.socialaccount.models import SocialAccount


class RecordingSocialAccountAdapter(DefaultSocialAccountAdapter):
    pre_social_login_calls = []

    def pre_social_login(self, request, sociallogin):
        self.pre_social_login_calls.append(sociallogin)


@pytest.fixture
def enable_merging(settings):
    settings.SOCIALACCOUNT_MERGE_ACCOUNTS = True


def dummy_login(client, **data):
    resp = client.post(reverse("dummy_login"))
    assert resp.status_code == 302
    return client.post(resp["location"], data)


def test_same_email_merge_decision(db, user_factory, sociallogin_factory, settings):
    settings.ACCOUNT_UNIQUE_EMAIL = True
    user = user_factory(email="merge@example.com", email_verified=True)
    sociallogin = sociallogin_factory(
        email=user.email, provider="dummy", uid="incoming"
    )

    plan = get_adapter().get_social_account_merge_plan(None, sociallogin)

    assert plan.decision == MergeDecision.MERGE
    assert plan.target_user == user
    assert plan.conflicts == ()
    assert plan.candidate_count == 1


def test_different_email_same_person_by_verified_phone(
    db, user_factory, sociallogin_factory, settings
):
    phone = "+12025550123"
    user = user_factory(
        email="old@example.com",
        phone=phone,
        phone_verified=True,
    )
    user.first_name = "Alice"
    user.save()
    sociallogin = sociallogin_factory(
        email="new@example.com", provider="dummy", uid="incoming"
    )
    sociallogin.phone = phone
    sociallogin.phone_verified = True
    sociallogin.user.first_name = "Alice"

    plan = get_adapter().get_social_account_merge_plan(None, sociallogin)

    assert plan.decision == MergeDecision.MERGE
    assert plan.target_user == user
    assert plan.conflicts == ()
    assert any(
        identity.kind == "phone" and identity.value == phone
        for identity in plan.identities
    )


def test_conflicting_profile_requires_confirmation(
    db, user_factory, sociallogin_factory
):
    user = user_factory(email="merge@example.com", email_verified=True)
    user.first_name = "Alice"
    user.save()
    sociallogin = sociallogin_factory(
        email=user.email, provider="dummy", uid="incoming"
    )
    sociallogin.user.first_name = "Bob"

    plan = get_adapter().get_social_account_merge_plan(None, sociallogin)

    assert plan.decision == MergeDecision.CONFIRM
    assert plan.requires_confirmation
    assert plan.target_user == user
    assert [(c.field, c.existing, c.incoming) for c in plan.conflicts] == [
        ("first_name", "alice", "bob")
    ]


def test_unverified_email_is_not_a_merge_candidate(
    db, user_factory, sociallogin_factory
):
    user = user_factory(email="merge@example.com", email_verified=False)
    sociallogin = sociallogin_factory(
        email=user.email, email_verified=True, provider="dummy", uid="incoming"
    )

    plan = get_adapter().get_social_account_merge_plan(None, sociallogin)

    assert plan.decision == MergeDecision.NONE
    assert plan.target_user is None


def test_same_email_is_merged_during_login(
    client, db, user_factory, enable_merging, settings
):
    user = user_factory(email="merge@example.com", email_verified=True)
    User = get_user_model()
    resp = dummy_login(
        client,
        id="123",
        email=user.email,
        email_verified=True,
    )

    assert resp.status_code == 302
    assert resp["location"] != reverse("socialaccount_merge")
    assert User.objects.count() == 1
    assert SocialAccount.objects.get(provider="dummy", uid="123").user == user


def test_different_email_same_person_is_merged_during_login(
    client, db, user_factory, enable_merging
):
    phone = "+12025550124"
    user = user_factory(
        email="old@example.com",
        phone=phone,
        phone_verified=True,
    )
    user.first_name = "Alice"
    user.save()
    resp = dummy_login(
        client,
        id="124",
        email="new@example.com",
        email_verified=True,
        phone=phone,
        phone_verified=True,
        first_name="Alice",
    )

    assert resp.status_code == 302
    assert resp["location"] != reverse("socialaccount_merge")
    assert get_user_model().objects.count() == 1
    assert SocialAccount.objects.get(provider="dummy", uid="124").user == user
    assert EmailAddress.objects.filter(
        user=user, email="new@example.com", verified=True
    ).exists()


def test_conflicting_merge_requires_manual_confirmation(
    client, db, user_factory, enable_merging
):
    user = user_factory(email="merge@example.com", email_verified=True)
    user.first_name = "Alice"
    user.save()
    resp = dummy_login(
        client,
        id="125",
        email=user.email,
        email_verified=True,
        first_name="Bob",
    )

    assert resp.status_code == 302
    assert resp["location"] == reverse("socialaccount_merge")
    assert get_user_model().objects.count() == 1
    assert not SocialAccount.objects.filter(provider="dummy", uid="125").exists()

    resp = client.get(reverse("socialaccount_merge"))
    assert resp.status_code == 200
    assert [conflict.field for conflict in resp.context["merge_plan"].conflicts] == [
        "first_name"
    ]

    resp = client.post(reverse("socialaccount_merge"))
    assert resp.status_code == 302
    assert resp["location"] != reverse("socialaccount_merge")
    assert get_user_model().objects.count() == 1
    assert SocialAccount.objects.get(provider="dummy", uid="125").user == user


def test_same_email_duplicate_accounts_are_merged_and_data_is_moved(
    client, db, user_factory, enable_merging
):
    source = user_factory(email="shared@example.com", email_verified=True)
    target = user_factory(email="shared@example.com", email_verified=False)
    SocialAccount.objects.create(user=source, provider="dummy", uid="201")
    SocialAccount.objects.create(user=target, provider="dummy", uid="202")

    resp = dummy_login(
        client,
        id="202",
        email="shared@example.com",
        email_verified=True,
    )
    assert resp.status_code == 302
    assert resp["location"] != reverse("socialaccount_merge")

    assert get_user_model().objects.count() == 1
    assert get_user_model().objects.get() == target
    assert SocialAccount.objects.get(uid="201").user == target
    assert SocialAccount.objects.get(uid="202").user == target
    address = EmailAddress.objects.get(email="shared@example.com")
    assert address.user == target
    assert address.verified


def test_existing_custom_adapter_remains_compatible(
    client, db, user_factory, enable_merging, settings
):
    settings.SOCIALACCOUNT_ADAPTER = (
        "tests.apps.socialaccount.test_merge.RecordingSocialAccountAdapter"
    )
    RecordingSocialAccountAdapter.pre_social_login_calls = []
    user = user_factory(email="merge@example.com", email_verified=True)

    resp = dummy_login(
        client,
        id="130",
        email=user.email,
        email_verified=True,
    )

    assert resp.status_code == 302
    assert RecordingSocialAccountAdapter.pre_social_login_calls
