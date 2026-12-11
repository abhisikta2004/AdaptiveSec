"""Authorization decisions. A security administrator is not a decrypt bypass."""

from __future__ import annotations


def can_view_metadata(user_id: str, role: str, owner_id: str, grantee_ids: set[str]) -> bool:
    if role == "security_admin":
        return True
    if user_id == owner_id:
        return True
    return user_id in grantee_ids


def can_decrypt(
    user_id: str,
    owner_id: str,
    grantee_ids: set[str],
    *,
    require_mfa: bool,
    mfa_verified: bool,
) -> tuple[bool, str]:
    if user_id != owner_id and user_id not in grantee_ids:
        return False, "decryption requires ownership or an explicit read grant"
    if require_mfa and not mfa_verified:
        return False, "this policy requires a verified MFA session before decryption"
    return True, "authorized"


def can_manage_grants(user_id: str, owner_id: str) -> bool:
    return user_id == owner_id


def can_verify_file(user_id: str, role: str, owner_id: str) -> bool:
    return user_id == owner_id or role == "security_admin"
