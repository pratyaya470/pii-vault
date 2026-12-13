"""Flask REST API exposing encrypted customer storage, blind-index search, and role masking."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, render_template, request

from pii_vault.db import CustomerVault
from pii_vault.keys import KeyRing
from pii_vault.masking import Role, parse_role


def _load_or_create_keyring(keyset_path: Path) -> KeyRing:
    if os.environ.get("PII_VAULT_KEYSET"):
        return KeyRing.from_env("PII_VAULT_KEYSET")
    if keyset_path.exists():
        return KeyRing.load_file(keyset_path)
    keyring = KeyRing.generate("v1")
    keyring.save_file(keyset_path)
    return keyring


def _seed_demo_records(vault: CustomerVault) -> None:
    if vault.dump_raw_rows():
        return
    vault.create_customer(
        full_name="Alice Johnson",
        email="alice@example.com",
        ssn="123-45-6789",
        phone="+1-555-234-5678",
        actor_role=Role.ADMIN,
    )
    vault.create_customer(
        full_name="Bob Martinez",
        email="bob.martinez@corp.org",
        ssn="987-65-4321",
        phone="+1-555-876-5432",
        actor_role=Role.ADMIN,
    )


def create_app(vault: CustomerVault | None = None) -> Flask:
    """Create the Flask application backed by `CustomerVault`."""
    app = Flask(__name__)

    keyset_path: Path | None = None
    if vault is None:
        data_dir = Path(os.environ.get("PII_VAULT_DIR", ".pii_vault_data"))
        keyset_path = data_dir / "keyset.json"
        keyring = _load_or_create_keyring(keyset_path)
        vault = CustomerVault(data_dir / "vault.db", keyring)
        if os.environ.get("PII_VAULT_SEED_DEMO", "1") != "0":
            _seed_demo_records(vault)

    app.config["VAULT"] = vault

    def _caller_role() -> Role:
        raw_role = request.headers.get("X-Role", Role.ANALYST.value)
        return parse_role(raw_role)

    @app.errorhandler(ValueError)
    def handle_value_error(exc: ValueError) -> tuple[Any, int]:
        return jsonify({"error": str(exc)}), 400

    @app.errorhandler(PermissionError)
    def handle_permission_error(exc: PermissionError) -> tuple[Any, int]:
        return jsonify({"error": str(exc)}), 403

    @app.get("/")
    def index() -> str:
        return render_template("index.html")

    @app.get("/health")
    def health() -> tuple[Any, int]:
        return jsonify({"status": "ok", "active_key_version": vault.keyring.active_version}), 200

    @app.post("/customers")
    def create_customer() -> tuple[Any, int]:
        role = _caller_role()
        payload = request.get_json(silent=True) or {}
        required = ("full_name", "email", "ssn", "phone")
        missing = [field for field in required if not payload.get(field)]
        if missing:
            return jsonify({"error": f"Missing required fields: {', '.join(missing)}"}), 400

        record = vault.create_customer(
            full_name=str(payload["full_name"]),
            email=str(payload["email"]),
            ssn=str(payload["ssn"]),
            phone=str(payload["phone"]),
            actor_role=role,
        )
        return jsonify(record), 201

    @app.get("/customers")
    def list_customers() -> tuple[Any, int]:
        role = _caller_role()
        return jsonify({"customers": vault.list_customers(role=role)}), 200

    @app.get("/customers/search")
    def search_customers() -> tuple[Any, int]:
        role = _caller_role()
        email = request.args.get("email")
        ssn = request.args.get("ssn")
        if email:
            matches = vault.find_by_email(email, role=role)
        elif ssn:
            matches = vault.find_by_ssn(ssn, role=role)
        else:
            return jsonify({"error": "Provide either 'email' or 'ssn' query parameter."}), 400
        return jsonify({"matches": matches}), 200

    @app.get("/customers/<customer_id>")
    def get_customer(customer_id: str) -> tuple[Any, int]:
        role = _caller_role()
        record = vault.get_customer(customer_id, role=role)
        if record is None:
            return jsonify({"error": "Customer not found."}), 404
        return jsonify(record), 200

    @app.get("/admin/raw-dump")
    def raw_dump() -> tuple[Any, int]:
        role = _caller_role()
        if role != Role.ADMIN:
            return jsonify({"error": "Admin role required to inspect raw database rows."}), 403
        return jsonify({"rows": vault.dump_raw_rows()}), 200

    @app.post("/admin/rotate-keys")
    def rotate_keys() -> tuple[Any, int]:
        role = _caller_role()
        payload = request.get_json(silent=True) or {}
        result = vault.rotate_keys(new_version=payload.get("new_version"), actor_role=role)
        if keyset_path is not None and not os.environ.get("PII_VAULT_KEYSET"):
            vault.keyring.save_file(keyset_path)
        return jsonify(result), 200

    @app.get("/admin/audit-logs")
    def audit_logs() -> tuple[Any, int]:
        role = _caller_role()
        if role not in {Role.ADMIN, Role.AUDITOR}:
            return jsonify({"error": "Admin or auditor role required."}), 403
        return jsonify({"audit_logs": vault.get_audit_logs()}), 200

    return app


if __name__ == "__main__":  # pragma: no cover
    port = int(os.environ.get("PORT", "5000"))
    host = os.environ.get("HOST", "0.0.0.0" if "PORT" in os.environ else "127.0.0.1")
    create_app().run(host=host, port=port, debug=False)
