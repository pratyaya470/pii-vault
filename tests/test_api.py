"""Flask REST API tests for PII Vault."""

from __future__ import annotations

from collections.abc import Generator

import pytest
from flask.testing import FlaskClient

from pii_vault.api import create_app
from pii_vault.db import CustomerVault
from pii_vault.keys import KeyRing


@pytest.fixture
def client() -> Generator[FlaskClient, None, None]:
    keyring = KeyRing.generate("v1")
    vault = CustomerVault(":memory:", keyring)
    app = create_app(vault=vault)
    app.config["TESTING"] = True
    try:
        yield app.test_client()
    finally:
        vault.close()


def test_api_lifecycle_and_role_enforcement(client: FlaskClient) -> None:
    dashboard = client.get("/")
    assert dashboard.status_code == 200
    assert b"PII Vault" in dashboard.data

    health = client.get("/health")
    assert health.status_code == 200
    assert health.get_json()["active_key_version"] == "v1"

    create_resp = client.post(
        "/customers",
        headers={"X-Role": "admin"},
        json={
            "full_name": "Ada Lovelace",
            "email": "ada@analytical.org",
            "ssn": "777-66-5555",
            "phone": "+44-20-7946-0921",
        },
    )
    assert create_resp.status_code == 201
    created = create_resp.get_json()
    customer_id = created["id"]

    # Support role sees masked PII
    support_resp = client.get(
        f"/customers/{customer_id}",
        headers={"X-Role": "support"},
    )
    assert support_resp.status_code == 200
    support_data = support_resp.get_json()
    assert support_data["email"] == "ad***@analytical.org"
    assert support_data["ssn"] == "***-**-5555"

    # Blind index search endpoint
    search_resp = client.get(
        "/customers/search?email=ADA@ANALYTICAL.ORG",
        headers={"X-Role": "analyst"},
    )
    assert search_resp.status_code == 200
    matches = search_resp.get_json()["matches"]
    assert len(matches) == 1
    assert matches[0]["email"] == "***@analytical.org"
    assert matches[0]["full_name"] == "[REDACTED]"

    # Non-admin blocked from raw dump and key rotation
    assert client.get("/admin/raw-dump", headers={"X-Role": "analyst"}).status_code == 403
    assert client.post("/admin/rotate-keys", headers={"X-Role": "support"}).status_code == 403

    # Admin can inspect raw dump and rotate keys
    raw_resp = client.get("/admin/raw-dump", headers={"X-Role": "admin"})
    assert raw_resp.status_code == 200
    assert raw_resp.get_json()["rows"][0]["email_enc"].startswith("enc:v1:")

    rot_resp = client.post("/admin/rotate-keys", headers={"X-Role": "admin"})
    assert rot_resp.status_code == 200
    assert rot_resp.get_json() == {"target_version": "v2", "rotated": 1, "skipped": 0}

    # Auditor can read audit logs
    audit_resp = client.get("/admin/audit-logs", headers={"X-Role": "auditor"})
    assert audit_resp.status_code == 200
    assert len(audit_resp.get_json()["audit_logs"]) >= 4


def test_env_dir_and_demo_seeding(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    data_dir = tmp_path / "vault_data"
    monkeypatch.setenv("PII_VAULT_DIR", str(data_dir))
    monkeypatch.setenv("PII_VAULT_SEED_DEMO", "1")
    monkeypatch.delenv("PII_VAULT_KEYSET", raising=False)

    app = create_app()
    vault: CustomerVault = app.config["VAULT"]
    try:
        client = app.test_client()
        resp = client.get("/customers", headers={"X-Role": "support"})
        assert resp.status_code == 200
        customers = resp.get_json()["customers"]
        assert len(customers) == 2
        assert customers[0]["email"] == "al***@example.com"
    finally:
        vault.close()
