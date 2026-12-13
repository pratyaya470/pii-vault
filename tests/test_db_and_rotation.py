"""Integration tests for encrypted storage, blind-index queries, audit logs, and key rotation."""

from __future__ import annotations

from pathlib import Path

import pytest

from pii_vault.db import CustomerVault
from pii_vault.keys import KeyRing
from pii_vault.masking import Role


def test_zero_plaintext_stored_on_disk(tmp_path: Path) -> None:
    db_file = tmp_path / "vault.db"
    keyring = KeyRing.generate("v1")

    with CustomerVault(db_file, keyring) as vault:
        vault.create_customer(
            full_name="Clara Oswald",
            email="clara.oswald@tardis.org",
            ssn="555-12-9876",
            phone="+1-555-901-2233",
        )

        raw_rows = vault.dump_raw_rows()
        assert len(raw_rows) == 1
        row = raw_rows[0]
        assert row["email_enc"].startswith("enc:v1:")
        assert row["email_bidx"].startswith("bidx:v1:")
        assert row["ssn_enc"].startswith("enc:v1:")

    raw_bytes = db_file.read_bytes()
    for secret in (b"Clara Oswald", b"clara.oswald@tardis.org", b"555-12-9876", b"901-2233"):
        assert secret not in raw_bytes


def test_blind_index_search_and_role_masking() -> None:
    keyring = KeyRing.generate("v1")
    with CustomerVault(":memory:", keyring) as vault:
        created = vault.create_customer(
            full_name="David Tennant",
            email="David.Tennant@example.com",
            ssn="321-65-4321",
            phone="+1-555-111-2222",
        )

        by_email = vault.find_by_email("david.tennant@example.com", role=Role.SUPPORT)
        assert len(by_email) == 1
        assert by_email[0]["id"] == created["id"]
        assert by_email[0]["email"] == "Da***@example.com"
        assert by_email[0]["ssn"] == "***-**-4321"

        by_ssn = vault.find_by_ssn("321654321", role=Role.ADMIN)
        assert len(by_ssn) == 1
        assert by_ssn[0]["full_name"] == "David Tennant"


def test_key_rotation_reencrypts_and_retires_old_key() -> None:
    keyring = KeyRing.generate("v1")
    with CustomerVault(":memory:", keyring) as vault:
        vault.create_customer(
            full_name="Grace Hopper",
            email="grace.hopper@navy.mil",
            ssn="999-88-7766",
            phone="+1-555-444-3322",
        )
        before = vault.dump_raw_rows()[0]

        stats = vault.rotate_keys(actor_role=Role.ADMIN)
        assert stats == {"target_version": "v2", "rotated": 1, "skipped": 0}

        after = vault.dump_raw_rows()[0]
        assert after["key_version"] == "v2"
        assert after["email_enc"] != before["email_enc"]
        assert after["email_bidx"] != before["email_bidx"]
        assert after["ssn_enc"] != before["ssn_enc"]
        assert after["ssn_bidx"] != before["ssn_bidx"]

        # Drop retired v1 key completely and verify lookup & decryption work with only v2
        keyring.drop_version("v1")
        matches = vault.find_by_email("grace.hopper@navy.mil", role=Role.ADMIN)
        assert len(matches) == 1
        assert matches[0]["ssn"] == "999-88-7766"

        # Running rotation again to same active version skips already-rotated records
        second_run = vault.rotate_keys(new_version="v2", actor_role=Role.ADMIN)
        assert second_run == {"target_version": "v2", "rotated": 0, "skipped": 1}


def test_non_admin_cannot_rotate_keys() -> None:
    keyring = KeyRing.generate("v1")
    with CustomerVault(":memory:", keyring) as vault:
        with pytest.raises(PermissionError):
            vault.rotate_keys(actor_role=Role.SUPPORT)


def test_audit_logs_never_leak_plaintext_pii() -> None:
    keyring = KeyRing.generate("v1")
    with CustomerVault(":memory:", keyring) as vault:
        rec = vault.create_customer(
            full_name="Alan Turing",
            email="alan@bletchley.uk",
            ssn="111-22-3333",
            phone="+44-555-0100",
        )
        vault.get_customer(rec["id"], role=Role.AUDITOR)
        logs = vault.get_audit_logs()
        serialized = " ".join(str(entry) for entry in logs)
        assert "Alan Turing" not in serialized
        assert "alan@bletchley.uk" not in serialized
        assert "111-22-3333" not in serialized
