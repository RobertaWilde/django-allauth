"""Public API for merging anonymous session context on login."""

from allauth.account.internal.flows.session_merge import (
    CapturedAnonymousSession,
    SessionMergeError,
    SessionMergeResult,
    capture_anonymous_session,
    merge_anonymous_session,
    record_anonymous_session,
)


__all__ = [
    "CapturedAnonymousSession",
    "SessionMergeError",
    "SessionMergeResult",
    "capture_anonymous_session",
    "merge_anonymous_session",
    "record_anonymous_session",
]
