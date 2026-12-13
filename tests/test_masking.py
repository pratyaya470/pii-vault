"""Tests for role-based dynamic PII masking."""

from __future__ import annotations

import pytest

from pii_vault.masking import Role, mask_customer_record, mask_value


@pytest.fixture
def sample_record() -> dict[str, str]:
    return {
        "id": "cust-123",
        "full_name": "Alice Johnson",
        "email": "alice.johnson@example.com",
        "ssn": "123-45-6789",
        "phone": "+1-555-234-5678",
        "key_version": "v1",
    }


def test_admin_sees_unmasked_pii(sample_record: dict[str, str]) -> None:
    masked = mask_customer_record(sample_record, Role.ADMIN)
    assert masked["full_name"] == "Alice Johnson"
    assert masked["email"] == "alice.johnson@example.com"
    assert masked["ssn"] == "123-45-6789"
    assert masked["phone"] == "+1-555-234-5678"
    assert masked["viewed_as_role"] == "admin"


def test_support_sees_partial_pii(sample_record: dict[str, str]) -> None:
    masked = mask_customer_record(sample_record, Role.SUPPORT)
    assert masked["full_name"] == "A*** J***"
    assert masked["email"] == "al***@example.com"
    assert masked["ssn"] == "***-**-6789"
    assert masked["phone"] == "***-***-5678"


def test_analyst_sees_domain_only_and_masked_identifiers(sample_record: dict[str, str]) -> None:
    masked = mask_customer_record(sample_record, Role.ANALYST)
    assert masked["full_name"] == "[REDACTED]"
    assert masked["email"] == "***@example.com"
    assert masked["ssn"] == "***-**-****"
    assert masked["phone"] == "***-***-****"


def test_auditor_sees_redacted_pii(sample_record: dict[str, str]) -> None:
    masked = mask_customer_record(sample_record, Role.AUDITOR)
    assert masked["full_name"] == "[REDACTED]"
    assert masked["email"] == "[REDACTED]"
    assert masked["ssn"] == "[REDACTED]"
    assert masked["phone"] == "[REDACTED]"
    assert masked["id"] == "cust-123"


def test_unknown_role_fails_closed() -> None:
    with pytest.raises(ValueError, match="Unknown role"):
        mask_value("email", "alice@example.com", "superuser")
