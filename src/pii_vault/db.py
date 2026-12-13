"""Encrypted SQLite repository, blind-index lookup, audit logging, and key rotation."""

from __future__ import annotations

import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pii_vault.crypto import FieldCipher, compute_blind_index
from pii_vault.keys import KeyRing
from pii_vault.masking import Role, mask_customer_record, parse_role

_TABLE_NAME = "customers"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _aad(column_name: str, record_id: str) -> str:
    """Construct Associated Authenticated Data binding ciphertext to table, column, and row."""
    return f"{_TABLE_NAME}:{column_name}:{record_id}"


class CustomerVault:
    """Stores and queries customer PII with zero plaintext persisted at rest."""

    def __init__(self, db_path: str | Path, keyring: KeyRing) -> None:
        self.db_path = str(db_path)
        self.keyring = keyring
        self.cipher = FieldCipher(keyring)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def __enter__(self) -> "CustomerVault":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        self._conn.close()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS customers (
                    id TEXT PRIMARY KEY,
                    full_name_enc TEXT NOT NULL,
                    email_enc TEXT NOT NULL,
                    email_bidx TEXT NOT NULL,
                    ssn_enc TEXT NOT NULL,
                    ssn_bidx TEXT NOT NULL,
                    phone_enc TEXT NOT NULL,
                    key_version TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_customers_email_bidx
                    ON customers(email_bidx);

                CREATE INDEX IF NOT EXISTS idx_customers_ssn_bidx
                    ON customers(ssn_bidx);

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    action TEXT NOT NULL,
                    actor_role TEXT NOT NULL,
                    target_id TEXT,
                    details TEXT NOT NULL
                );
                """
            )

    def _log_audit(
        self,
        action: str,
        actor_role: Role | str,
        target_id: str | None,
        details: str,
    ) -> None:
        role_val = parse_role(actor_role).value
        self._conn.execute(
            """
            INSERT INTO audit_logs (timestamp, action, actor_role, target_id, details)
            VALUES (?, ?, ?, ?, ?)
            """,
            (_utc_now(), action, role_val, target_id, details),
        )

    def _decrypt_row(self, row: sqlite3.Row) -> dict[str, Any]:
        record_id = row["id"]
        return {
            "id": record_id,
            "full_name": self.cipher.decrypt(row["full_name_enc"], aad_context=_aad("full_name", record_id)),
            "email": self.cipher.decrypt(row["email_enc"], aad_context=_aad("email", record_id)),
            "ssn": self.cipher.decrypt(row["ssn_enc"], aad_context=_aad("ssn", record_id)),
            "phone": self.cipher.decrypt(row["phone_enc"], aad_context=_aad("phone", record_id)),
            "key_version": row["key_version"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def create_customer(
        self,
        *,
        full_name: str,
        email: str,
        ssn: str,
        phone: str,
        actor_role: Role | str = Role.ADMIN,
    ) -> dict[str, Any]:
        """Encrypt PII fields, compute blind indexes, and persist a new customer."""
        parsed_role = parse_role(actor_role)
        record_id = str(uuid.uuid4())
        now = _utc_now()
        ver = self.keyring.active_version

        full_name_enc = self.cipher.encrypt(full_name, aad_context=_aad("full_name", record_id), version=ver)
        email_enc = self.cipher.encrypt(email, aad_context=_aad("email", record_id), version=ver)
        ssn_enc = self.cipher.encrypt(ssn, aad_context=_aad("ssn", record_id), version=ver)
        phone_enc = self.cipher.encrypt(phone, aad_context=_aad("phone", record_id), version=ver)

        email_bidx = compute_blind_index("email", email, keyring=self.keyring, version=ver)
        ssn_bidx = compute_blind_index("ssn", ssn, keyring=self.keyring, version=ver)

        with self._conn:
            self._conn.execute(
                """
                INSERT INTO customers (
                    id, full_name_enc, email_enc, email_bidx, ssn_enc, ssn_bidx,
                    phone_enc, key_version, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record_id,
                    full_name_enc,
                    email_enc,
                    email_bidx,
                    ssn_enc,
                    ssn_bidx,
                    phone_enc,
                    ver,
                    now,
                    now,
                ),
            )
            self._log_audit(
                action="CREATE_CUSTOMER",
                actor_role=parsed_role,
                target_id=record_id,
                details=f"Created encrypted record under key {ver}",
            )

        plaintext_record = {
            "id": record_id,
            "full_name": full_name,
            "email": email,
            "ssn": ssn,
            "phone": phone,
            "key_version": ver,
            "created_at": now,
            "updated_at": now,
        }
        return mask_customer_record(plaintext_record, parsed_role)

    def get_customer(self, customer_id: str, *, role: Role | str = Role.ANALYST) -> dict[str, Any] | None:
        """Retrieve a customer by ID, returning fields masked for `role`."""
        parsed_role = parse_role(role)
        row = self._conn.execute(
            "SELECT * FROM customers WHERE id = ?",
            (customer_id,),
        ).fetchone()
        if row is None:
            return None

        record = self._decrypt_row(row)
        with self._conn:
            self._log_audit(
                action="READ_CUSTOMER",
                actor_role=parsed_role,
                target_id=customer_id,
                details="Retrieved and dynamically masked customer record",
            )
        return mask_customer_record(record, parsed_role)

    def _find_by_blind_index(
        self,
        *,
        field_name: str,
        column_name: str,
        query_value: str,
        role: Role | str,
    ) -> list[dict[str, Any]]:
        parsed_role = parse_role(role)
        # Support seamless lookups across all versions currently retained in KeyRing.
        candidates = [
            compute_blind_index(field_name, query_value, keyring=self.keyring, version=ver)
            for ver in self.keyring.versions
        ]
        placeholders = ", ".join("?" for _ in candidates)
        rows = self._conn.execute(
            f"SELECT * FROM customers WHERE {column_name} IN ({placeholders})",
            candidates,
        ).fetchall()

        results = [mask_customer_record(self._decrypt_row(row), parsed_role) for row in rows]
        with self._conn:
            self._log_audit(
                action=f"SEARCH_{field_name.upper()}",
                actor_role=parsed_role,
                target_id=results[0]["id"] if len(results) == 1 else None,
                details=f"Blind-index search matched {len(results)} record(s)",
            )
        return results

    def find_by_email(self, email: str, *, role: Role | str = Role.ANALYST) -> list[dict[str, Any]]:
        """Query customers by email using its HMAC blind index (no plaintext scan)."""
        return self._find_by_blind_index(
            field_name="email",
            column_name="email_bidx",
            query_value=email,
            role=role,
        )

    def find_by_ssn(self, ssn: str, *, role: Role | str = Role.ANALYST) -> list[dict[str, Any]]:
        """Query customers by SSN using its HMAC blind index (no plaintext scan)."""
        return self._find_by_blind_index(
            field_name="ssn",
            column_name="ssn_bidx",
            query_value=ssn,
            role=role,
        )

    def list_customers(self, *, role: Role | str = Role.ANALYST) -> list[dict[str, Any]]:
        """List all customers dynamically masked for `role`."""
        parsed_role = parse_role(role)
        rows = self._conn.execute("SELECT * FROM customers ORDER BY created_at ASC").fetchall()
        with self._conn:
            self._log_audit(
                action="LIST_CUSTOMERS",
                actor_role=parsed_role,
                target_id=None,
                details=f"Listed {len(rows)} customer record(s)",
            )
        return [mask_customer_record(self._decrypt_row(row), parsed_role) for row in rows]

    def dump_raw_rows(self) -> list[dict[str, Any]]:
        """Return raw database rows (ciphertexts and blind-index digests) for inspection."""
        rows = self._conn.execute("SELECT * FROM customers ORDER BY created_at ASC").fetchall()
        return [dict(row) for row in rows]

    def get_audit_logs(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return recent compliance audit log entries."""
        rows = self._conn.execute(
            "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]

    def rotate_keys(
        self,
        *,
        new_version: str | None = None,
        actor_role: Role | str = Role.ADMIN,
    ) -> dict[str, Any]:
        """Promote a new key version (if needed) and re-encrypt all records atomically."""
        parsed_role = parse_role(actor_role)
        if parsed_role != Role.ADMIN:
            raise PermissionError("Only 'admin' role can execute key rotation.")

        if new_version is not None and self.keyring.has_version(new_version):
            target_version = new_version
            self.keyring.active_version = new_version
        else:
            target_version = self.keyring.add_new_version(new_version)

        rows = self._conn.execute("SELECT * FROM customers").fetchall()
        rotated = 0
        skipped = 0
        now = _utc_now()

        with self._conn:
            for row in rows:
                if row["key_version"] == target_version:
                    skipped += 1
                    continue

                record_id = row["id"]
                plaintext = self._decrypt_row(row)

                self._conn.execute(
                    """
                    UPDATE customers
                    SET full_name_enc = ?,
                        email_enc = ?,
                        email_bidx = ?,
                        ssn_enc = ?,
                        ssn_bidx = ?,
                        phone_enc = ?,
                        key_version = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        self.cipher.encrypt(
                            plaintext["full_name"],
                            aad_context=_aad("full_name", record_id),
                            version=target_version,
                        ),
                        self.cipher.encrypt(
                            plaintext["email"],
                            aad_context=_aad("email", record_id),
                            version=target_version,
                        ),
                        compute_blind_index(
                            "email",
                            plaintext["email"],
                            keyring=self.keyring,
                            version=target_version,
                        ),
                        self.cipher.encrypt(
                            plaintext["ssn"],
                            aad_context=_aad("ssn", record_id),
                            version=target_version,
                        ),
                        compute_blind_index(
                            "ssn",
                            plaintext["ssn"],
                            keyring=self.keyring,
                            version=target_version,
                        ),
                        self.cipher.encrypt(
                            plaintext["phone"],
                            aad_context=_aad("phone", record_id),
                            version=target_version,
                        ),
                        target_version,
                        now,
                        record_id,
                    ),
                )
                rotated += 1

            self._log_audit(
                action="ROTATE_KEYS",
                actor_role=parsed_role,
                target_id=None,
                details=f"Rotated {rotated} record(s) to key {target_version} (skipped {skipped})",
            )

        return {
            "target_version": target_version,
            "rotated": rotated,
            "skipped": skipped,
        }
