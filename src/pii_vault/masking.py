"""Role-based dynamic data masking for decrypted PII fields."""

from __future__ import annotations

import re
from enum import Enum
from typing import Any


class Role(str, Enum):
    """Access roles controlling dynamic PII visibility."""

    ADMIN = "admin"
    SUPPORT = "support"
    ANALYST = "analyst"
    AUDITOR = "auditor"


PII_FIELDS = ("full_name", "email", "ssn", "phone")


def parse_role(role: Role | str) -> Role:
    """Validate and normalize a role name (fails closed on unknown roles)."""
    if isinstance(role, Role):
        return role
    try:
        return Role(role.strip().lower())
    except ValueError as exc:
        allowed = ", ".join(r.value for r in Role)
        raise ValueError(f"Unknown role '{role}'. Allowed roles: {allowed}.") from exc


def _mask_email(value: str, role: Role) -> str:
    if "@" not in value:
        return "[REDACTED]"
    local, domain = value.split("@", 1)
    if role == Role.SUPPORT:
        prefix = local[:2] if len(local) > 2 else ""
        return f"{prefix}***@{domain}"
    if role == Role.ANALYST:
        return f"***@{domain}"
    return "[REDACTED]"


def _mask_ssn(value: str, role: Role) -> str:
    digits = re.sub(r"\D", "", value)
    if role == Role.SUPPORT and len(digits) >= 4:
        return f"***-**-{digits[-4:]}"
    if role == Role.ANALYST:
        return "***-**-****"
    return "[REDACTED]"


def _mask_phone(value: str, role: Role) -> str:
    digits = re.sub(r"\D", "", value)
    if role == Role.SUPPORT and len(digits) >= 4:
        return f"***-***-{digits[-4:]}"
    if role == Role.ANALYST:
        return "***-***-****"
    return "[REDACTED]"


def _mask_name(value: str, role: Role) -> str:
    if role == Role.SUPPORT:
        parts = value.split()
        if not parts:
            return "[REDACTED]"
        return " ".join(f"{part[0]}***" for part in parts)
    return "[REDACTED]"


def mask_value(field_name: str, value: str, role: Role | str) -> str:
    """Dynamically mask a single plaintext PII field according to the caller's role."""
    parsed_role = parse_role(role)
    if parsed_role == Role.ADMIN:
        return value

    if field_name == "email":
        return _mask_email(value, parsed_role)
    if field_name == "ssn":
        return _mask_ssn(value, parsed_role)
    if field_name == "phone":
        return _mask_phone(value, parsed_role)
    if field_name == "full_name":
        return _mask_name(value, parsed_role)

    return "[REDACTED]"


def mask_customer_record(record: dict[str, Any], role: Role | str) -> dict[str, Any]:
    """Return a copy of a customer record with PII fields dynamically masked."""
    parsed_role = parse_role(role)
    masked = dict(record)
    for field_name in PII_FIELDS:
        if field_name in masked and masked[field_name] is not None:
            masked[field_name] = mask_value(field_name, str(masked[field_name]), parsed_role)
    masked["viewed_as_role"] = parsed_role.value
    return masked
