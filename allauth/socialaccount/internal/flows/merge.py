from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from django.contrib.auth.base_user import AbstractBaseUser
from django.core.exceptions import ValidationError
from django.db import transaction
from django.http import HttpRequest, HttpResponseRedirect
from django.shortcuts import resolve_url

from allauth.account.internal.userkit import user_email, user_field, user_username
from allauth.account.models import EmailAddress
from allauth.core.exceptions import ImmediateHttpResponse
from allauth.socialaccount import signals
from allauth.socialaccount.models import SocialAccount, SocialLogin


if TYPE_CHECKING:
    from allauth.socialaccount.adapter import DefaultSocialAccountAdapter


MERGE_SESSION_KEY = "socialaccount_merge"


class MergeDecision(enum.StrEnum):
    NONE = "none"
    MERGE = "merge"
    CONFIRM = "confirm"


@dataclass(frozen=True)
class MergeIdentity:
    """A provider-verified piece of evidence identifying a local account."""

    kind: str
    value: str


@dataclass(frozen=True)
class MergeConflict:
    field: str
    existing: str
    incoming: str


@dataclass
class MergePlan:
    target_user: AbstractBaseUser | None = None
    users_to_merge: tuple[AbstractBaseUser, ...] = ()
    identities: tuple[MergeIdentity, ...] = ()
    conflicts: tuple[MergeConflict, ...] = ()
    candidate_count: int = 0
    _decision_override: MergeDecision | None = field(default=None, repr=False)

    @property
    def decision(self) -> MergeDecision:
        if self._decision_override is not None:
            return self._decision_override
        if self.target_user is None:
            return MergeDecision.NONE
        if self.conflicts or self.candidate_count > 1:
            return MergeDecision.CONFIRM
        return MergeDecision.MERGE

    @property
    def requires_confirmation(self) -> bool:
        return self.decision == MergeDecision.CONFIRM


_PROFILE_CONFLICT_FIELDS = ("first_name", "last_name")


def _normalize(value) -> str:
    if value is None:
        return ""
    return str(value).strip().casefold()


def _add_candidate(candidates: list[AbstractBaseUser], user) -> None:
    if user is None or not getattr(user, "pk", None):
        return
    if not getattr(user, "is_active", True):
        return
    if any(candidate.pk == user.pk for candidate in candidates):
        return
    candidates.append(user)


def get_default_merge_identities(sociallogin: SocialLogin) -> list[MergeIdentity]:
    """
    Returns the identities that may be used to find an existing local account.

    Only information that the provider explicitly marked as verified is used.
    Adapters can override ``get_social_account_merge_identities()`` to add
    additional verified identities (for example, a national identity number
    or an employee ID).
    """
    identities: list[MergeIdentity] = []
    for email_address in sociallogin.email_addresses:
        if email_address.verified and email_address.email:
            identities.append(
                MergeIdentity(kind="email", value=email_address.email.lower())
            )
    if sociallogin.phone and sociallogin.phone_verified:
        identities.append(MergeIdentity(kind="phone", value=str(sociallogin.phone)))
    provider = sociallogin.account.provider
    uid = sociallogin.account.uid
    if provider and uid:
        identities.append(
            MergeIdentity(kind="socialaccount", value=f"{provider}:{uid}")
        )
    deduped: list[MergeIdentity] = []
    for identity in identities:
        if identity not in deduped:
            deduped.append(identity)
    return deduped


def get_default_merge_candidates(
    sociallogin: SocialLogin, identities: list[MergeIdentity]
) -> list[AbstractBaseUser]:
    from allauth.account.adapter import get_adapter as get_account_adapter

    candidates: list[AbstractBaseUser] = []
    account_adapter = get_account_adapter()
    for identity in identities:
        if identity.kind == "email":
            addresses = EmailAddress.objects.filter(
                email=identity.value.lower(), verified=True
            ).select_related("user")
            for address in addresses:
                _add_candidate(candidates, address.user)
        elif identity.kind == "phone":
            if not account_adapter._has_phone_impl:
                continue
            user = account_adapter.get_user_by_phone(identity.value)
            phone = account_adapter.get_phone(user) if user else None
            if phone and phone[0] == identity.value and phone[1]:
                _add_candidate(candidates, user)
        elif identity.kind == "socialaccount":
            provider, _, uid = identity.value.partition(":")
            accounts = SocialAccount.objects.filter(
                provider=provider, uid=uid
            ).select_related("user")
            for account in accounts:
                _add_candidate(candidates, account.user)
    return candidates


def get_default_merge_conflicts(
    sociallogin: SocialLogin,
    target_user: AbstractBaseUser,
    users_to_merge: tuple[AbstractBaseUser, ...],
) -> list[MergeConflict]:
    from allauth.account.adapter import get_adapter as get_account_adapter

    conflicts: list[MergeConflict] = []
    incoming_user = sociallogin.user
    compared_users = [user for user in users_to_merge if user.pk != target_user.pk]
    if incoming_user is not None and incoming_user.pk != target_user.pk:
        compared_users.append(incoming_user)

    for other_user in compared_users:
        for field_name in _PROFILE_CONFLICT_FIELDS:
            existing = _normalize(user_field(target_user, field_name))
            incoming = _normalize(user_field(other_user, field_name))
            if existing and incoming and existing != incoming:
                conflict = MergeConflict(
                    field=field_name,
                    existing=existing,
                    incoming=incoming,
                )
                if conflict not in conflicts:
                    conflicts.append(conflict)
    account_adapter = get_account_adapter()
    if account_adapter._has_phone_impl:
        target_phone = account_adapter.get_phone(target_user)
        if (
            sociallogin.phone
            and sociallogin.phone_verified
            and target_phone
            and target_phone[1]
            and target_phone[0] != sociallogin.phone
        ):
            conflict = MergeConflict(
                field="phone",
                existing=target_phone[0],
                incoming=str(sociallogin.phone),
            )
            if conflict not in conflicts:
                conflicts.append(conflict)
        for other_user in users_to_merge:
            other_phone = account_adapter.get_phone(other_user)
            if (
                target_phone
                and target_phone[1]
                and other_phone
                and other_phone[1]
                and target_phone[0] != other_phone[0]
            ):
                conflict = MergeConflict(
                    field="phone",
                    existing=target_phone[0],
                    incoming=other_phone[0],
                )
                if conflict not in conflicts:
                    conflicts.append(conflict)
    try:
        from allauth import app_settings as allauth_settings

        if allauth_settings.MFA_ENABLED:
            from allauth.mfa.models import Authenticator

            target_types = set(
                Authenticator.objects.filter(user_id=target_user.pk).values_list(
                    "type", flat=True
                )
            )
            for other_user in users_to_merge:
                other_types = set(
                    Authenticator.objects.filter(user_id=other_user.pk).values_list(
                        "type", flat=True
                    )
                )
                for authenticator_type in target_types & other_types:
                    conflict = MergeConflict(
                        field=f"mfa:{authenticator_type}",
                        existing="configured",
                        incoming="configured",
                    )
                    if conflict not in conflicts:
                        conflicts.append(conflict)
    except ImportError:
        pass
    return conflicts


def get_default_merge_target(
    candidates: list[AbstractBaseUser],
) -> AbstractBaseUser | None:
    if not candidates:
        return None
    if len(candidates) == 1:
        return candidates[0]

    def sort_key(user):
        date_joined = getattr(user, "date_joined", None)
        return (date_joined is None, date_joined, user.pk)

    return sorted(candidates, key=sort_key)[0]


def build_merge_plan(
    request: HttpRequest,
    sociallogin: SocialLogin,
    adapter: DefaultSocialAccountAdapter | None = None,
) -> MergePlan:
    from allauth.socialaccount.adapter import get_adapter

    adapter = adapter or get_adapter(request)
    identities = tuple(
        adapter.get_social_account_merge_identities(request, sociallogin)
    )
    candidates = adapter.get_social_account_merge_candidates(
        request, sociallogin, identities
    )
    current_user = sociallogin.user if sociallogin.is_existing else None
    if current_user is not None:
        candidates = [
            candidate for candidate in candidates if candidate.pk != current_user.pk
        ]
    if not candidates:
        return MergePlan(identities=identities, candidate_count=0)

    if current_user is not None:
        target_user = current_user
        users_to_merge = tuple(candidates)
    else:
        target_user = adapter.get_social_account_merge_target(
            request, sociallogin, candidates
        )
        if target_user is None:
            return MergePlan(identities=identities, candidate_count=len(candidates))
        users_to_merge = tuple(
            candidate for candidate in candidates if candidate.pk != target_user.pk
        )
    conflicts = tuple(
        adapter.get_social_account_merge_conflicts(
            request, sociallogin, target_user, users_to_merge
        )
    )
    return MergePlan(
        target_user=target_user,
        users_to_merge=users_to_merge,
        identities=identities,
        conflicts=conflicts,
        candidate_count=len(candidates),
    )


def _merge_emails(source: AbstractBaseUser, target: AbstractBaseUser) -> None:
    target_primary = EmailAddress.objects.filter(
        user_id=target.pk, primary=True
    ).first()
    target_emails = {
        address.email.lower(): address
        for address in EmailAddress.objects.filter(user_id=target.pk)
    }
    for address in EmailAddress.objects.filter(user_id=source.pk).order_by("pk"):
        existing = target_emails.get(address.email.lower())
        if existing:
            promote_existing = address.verified and not existing.verified
            address.delete()
            if promote_existing:
                existing.set_verified()
            continue
        was_primary = address.primary
        address.user = target
        address.primary = False
        address.save(update_fields=["user", "primary"])
        target_emails[address.email.lower()] = address
        if was_primary and target_primary is None:
            target_primary = address
    if target_primary is None:
        target_primary = (
            EmailAddress.objects.filter(user_id=target.pk)
            .order_by("-verified", "-primary", "pk")
            .first()
        )
    if target_primary:
        target_primary.set_as_primary(conditional=True)


def _add_verified_emails(sociallogin: SocialLogin, target: AbstractBaseUser) -> None:
    for address in sociallogin.email_addresses:
        if not address.verified or not address.email:
            continue
        email = address.email.lower()
        existing = EmailAddress.objects.filter(user_id=target.pk, email=email).first()
        if existing:
            if not existing.verified:
                existing.set_verified()
            continue
        if EmailAddress.objects.filter(email=email, verified=True).exists():
            continue
        new_address = EmailAddress.objects.create(
            user=target,
            email=email,
            verified=True,
            primary=False,
        )
        if address.primary:
            new_address.set_as_primary(conditional=True)
    if not EmailAddress.objects.filter(user_id=target.pk, primary=True).exists():
        primary = EmailAddress.objects.filter(user_id=target.pk).order_by("pk").first()
        if primary:
            primary.set_as_primary(conditional=True)
    primary = EmailAddress.objects.filter(user_id=target.pk, primary=True).first()
    if primary and (user_email(target) or "").lower() != primary.email.lower():
        user_email(target, primary.email, commit=True)


def _snapshot_user_fields(source: AbstractBaseUser) -> dict[str, object]:
    ret: dict[str, object] = {
        "email": user_email(source),
        "username": user_username(source),
        "password": source.password,
    }
    for field_name in _PROFILE_CONFLICT_FIELDS:
        ret[field_name] = user_field(source, field_name)
    return ret


def _merge_user_fields(values: dict[str, object], target: AbstractBaseUser) -> None:
    if not user_email(target) and values["email"]:
        user_email(target, str(values["email"]))
    if not user_username(target) and values["username"]:
        user_username(target, str(values["username"]))
    for field_name in _PROFILE_CONFLICT_FIELDS:
        if not user_field(target, field_name) and values[field_name]:
            user_field(target, field_name, values[field_name])
    if not target.has_usable_password() and values["password"]:
        target.password = str(values["password"])
    target.save()


def _move_allauth_related_objects(
    source: AbstractBaseUser, target: AbstractBaseUser
) -> None:
    SocialAccount.objects.filter(user_id=source.pk).update(user_id=target.pk)
    try:
        from allauth import app_settings as allauth_settings

        if allauth_settings.MFA_ENABLED:
            from allauth.mfa.models import Authenticator

            target_types = set(
                Authenticator.objects.filter(user_id=target.pk).values_list(
                    "type", flat=True
                )
            )
            for authenticator in Authenticator.objects.filter(user_id=source.pk):
                if authenticator.type in target_types:
                    authenticator.delete()
                else:
                    authenticator.user_id = target.pk
                    authenticator.save(update_fields=["user"])
        if allauth_settings.USERSESSIONS_ENABLED:
            from allauth.usersessions.models import UserSession

            UserSession.objects.filter(user_id=source.pk).update(user_id=target.pk)
    except ImportError:
        pass


def _merge_verified_phone(source: AbstractBaseUser, target: AbstractBaseUser) -> None:
    from allauth.account.adapter import get_adapter as get_account_adapter

    account_adapter = get_account_adapter()
    if not account_adapter._has_phone_impl:
        return
    source_phone = account_adapter.get_phone(source)
    target_phone = account_adapter.get_phone(target)
    if source_phone and source_phone[1] and (not target_phone or not target_phone[1]):
        account_adapter.set_phone(target, source_phone[0], True)


def _merge_user(
    request: HttpRequest,
    sociallogin: SocialLogin,
    source: AbstractBaseUser,
    target: AbstractBaseUser,
) -> None:
    if source.pk == target.pk:
        return
    from allauth.socialaccount.adapter import get_adapter

    adapter = get_adapter(request)
    source_values = _snapshot_user_fields(source)
    with transaction.atomic():
        _merge_emails(source, target)
        _move_allauth_related_objects(source, target)
        _merge_verified_phone(source, target)
        adapter.merge_social_account_user_data(request, source, target, sociallogin)
        source.delete()
        _merge_user_fields(source_values, target)
    signals.social_account_merged.send(
        sender=SocialAccount,
        request=request,
        sociallogin=sociallogin,
        source_user=source,
        target_user=target,
    )
    sociallogin.user = target


def merge_social_accounts(
    request: HttpRequest,
    sociallogin: SocialLogin,
    target_user: AbstractBaseUser,
    users_to_merge: tuple[AbstractBaseUser, ...],
) -> None:
    from allauth.account.adapter import get_adapter as get_account_adapter

    for source in users_to_merge:
        _merge_user(request, sociallogin, source, target_user)
    account_adapter = get_account_adapter()
    target_phone = None
    if account_adapter._has_phone_impl:
        target_phone = account_adapter.get_phone(target_user)
    if sociallogin.user is None or sociallogin.user.pk != target_user.pk:
        if sociallogin.account.pk:
            sociallogin.account.user = target_user
            sociallogin.account.save(update_fields=["user"])
            sociallogin.user = target_user
        else:
            sociallogin.connect(request, target_user)
    if target_phone and target_phone[1]:
        current_phone = (
            account_adapter.get_phone(target_user)
            if account_adapter._has_phone_impl
            else None
        )
        if current_phone != target_phone:
            account_adapter.set_phone(target_user, target_phone[0], True)
    _add_verified_emails(sociallogin, target_user)
    sociallogin.user = target_user
    sociallogin._did_authenticate_by_email = None


def execute_merge_plan(
    request: HttpRequest,
    sociallogin: SocialLogin,
    plan: MergePlan,
    *,
    confirmed: bool = False,
) -> None:
    if plan.target_user is None:
        return
    if plan.requires_confirmation and not confirmed:
        raise ValidationError("Merge requires confirmation.")
    from allauth.socialaccount.adapter import get_adapter

    get_adapter(request).merge_social_accounts(
        request,
        sociallogin,
        plan.target_user,
        plan.users_to_merge,
    )


def stash_pending_merge(request: HttpRequest, sociallogin: SocialLogin) -> None:
    request.session[MERGE_SESSION_KEY] = sociallogin.serialize()


def clear_pending_merge(request: HttpRequest) -> None:
    request.session.pop(MERGE_SESSION_KEY, None)


def get_pending_merge(request: HttpRequest) -> SocialLogin | None:
    if data := request.session.get(MERGE_SESSION_KEY):
        try:
            return SocialLogin.deserialize(data)
        except ValueError:
            return None
    return None


def process_social_login(request: HttpRequest, sociallogin: SocialLogin) -> None:
    """
    Applies merge detection to a social login before it is processed.

    Non-conflicting merges are applied immediately. A conflicting or
    ambiguous match is never merged automatically; the user is redirected to
    the merge confirmation view instead.
    """
    from allauth.socialaccount.adapter import get_adapter

    adapter = get_adapter(request)
    confirmed = sociallogin.state.pop("merge_confirmed", False)
    if confirmed:
        plan = adapter.get_social_account_merge_plan(request, sociallogin)
        if plan.target_user is not None:
            execute_merge_plan(request, sociallogin, plan, confirmed=True)
        return
    if adapter.is_social_account_merge_allowed(request, sociallogin):
        plan = adapter.get_social_account_merge_plan(request, sociallogin)
        if plan.decision == MergeDecision.MERGE:
            execute_merge_plan(request, sociallogin, plan)
        elif plan.decision == MergeDecision.CONFIRM:
            if sociallogin.is_headless:
                raise adapter.validation_error("merge_conflict")
            stash_pending_merge(request, sociallogin)
            raise ImmediateHttpResponse(
                HttpResponseRedirect(resolve_url("socialaccount_merge"))
            )
