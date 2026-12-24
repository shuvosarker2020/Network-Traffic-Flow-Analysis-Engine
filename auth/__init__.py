"""
Local Air-Gapped Authentication, RBAC & Granular View Scope Package for AegisFlow.
"""

from auth.auth_manager import (
    ALL_USER_TABS,
    DEFAULT_USER_SCOPE,
    AuthManager,
    auth_manager,
    normalize_scope,
)
from auth.scope_sql import (
    build_user_scope_sql,
    clamp_minutes_for_user,
    device_allowed_by_scope,
    interface_allowed_by_scope,
    scope_requires_raw_flows,
    tab_allowed_for_user,
)

__all__ = [
    "ALL_USER_TABS",
    "DEFAULT_USER_SCOPE",
    "AuthManager",
    "auth_manager",
    "normalize_scope",
    "build_user_scope_sql",
    "clamp_minutes_for_user",
    "device_allowed_by_scope",
    "interface_allowed_by_scope",
    "scope_requires_raw_flows",
    "tab_allowed_for_user",
]
