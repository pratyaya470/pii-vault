# PII Vault — Field-Level Encryption, Blind Indexing & Dynamic Data Masking

A privacy-engineering reference implementation that protects sensitive Personally Identifiable Information (PII) at rest in SQL databases using **AES-256-GCM authenticated encryption**, **HMAC-SHA256 blind indexing**, **role-based dynamic data masking**, and **zero-downtime key rotation**.

## Why This Matters

Disk-level encryption (TDE) protects against stolen drives, **not** compromised database credentials, SQL injection dumps, or over-privileged analysts. PII Vault encrypts sensitive columns in the application layer before they ever touch SQLite/SQL, while preserving indexed equality lookups and compliance-friendly role views.

## Security Architecture

- **HKDF-SHA256 Subkey Separation (`src/pii_vault/keys.py`)**: Derives independent 256-bit keys from each versioned master key for encryption (`pii-vault:aes-256-gcm`) vs. blind indexing (`pii-vault:hmac-sha256-blind-index`), avoiding cross-primitive key reuse.
- **Authenticated Encryption with Associated Data (`src/pii_vault/crypto.py`)**: Encrypts every PII column (`full_name`, `email`, `ssn`, `phone`) using **AES-256-GCM** with fresh 96-bit random nonces (`os.urandom(12)`) and AAD bound to `customers:<column>:<record_id>` to defeat ciphertext-transplantation attacks across rows or columns.
- **Domain-Separated Blind Indexing (`src/pii_vault/crypto.py`)**: Canonicalizes inputs (case-folding emails, stripping punctuation on SSNs/phones) and computes `HMAC-SHA256(bidx_key, "<field>:<normalized>")` so SQL `WHERE email_bidx = ?` queries stay indexed without storing plaintext or leaking equality across fields.
- **Role-Based Dynamic Masking (`src/pii_vault/masking.py`)**: Enforces least-privilege views (`admin`, `support`, `analyst`, `auditor`) and fails closed on unknown roles.
- **Transactional Key Rotation & Audit Trail (`src/pii_vault/db.py`)**: Atomically re-encrypts records and blind indexes from `v1` to `v2`, supports multi-version lookup during transition, and records sanitized compliance audit logs with zero plaintext PII.

### Dynamic Masking Matrix

| Role | `full_name` | `email` | `ssn` | `phone` |
| --- | --- | --- | --- | --- |
| `admin` | `Alice Johnson` | `alice.johnson@example.com` | `123-45-6789` | `+1-555-234-5678` |
| `support` | `A*** J***` | `al***@example.com` | `***-**-6789` | `***-***-5678` |
| `analyst` | `[REDACTED]` | `***@example.com` | `***-**-****` | `***-***-****` |
| `auditor` | `[REDACTED]` | `[REDACTED]` | `[REDACTED]` | `[REDACTED]` |

## Project Structure

```text
pii-vault/
├── pyproject.toml
├── requirements.txt
├── src/pii_vault/
│   ├── keys.py       # Versioned KeyRing + HKDF-SHA256 subkey derivation
│   ├── crypto.py     # AES-256-GCM FieldCipher + HMAC-SHA256 blind indexing
│   ├── masking.py    # Role-based dynamic PII masking policy
│   ├── db.py         # Encrypted SQLite repository, audit logs, key rotation
│   ├── api.py        # Flask REST API with X-Role enforcement
│   └── cli.py        # Rich/Typer CLI and interactive demo
└── tests/
    ├── test_crypto.py
    ├── test_masking.py
    ├── test_db_and_rotation.py
    └── test_api.py
```

## Quickstart

### 1. Install Dependencies

```bash
pip install -e ".[dev]"
```

Or without editable install:

```bash
pip install -r requirements.txt
```

### 2. Run the Interactive Security Demo

```bash
PYTHONPATH=src python3 -m pii_vault.cli demo
```

The demo inserts sample customers under `v1`, displays raw ciphertext and blind indexes stored in SQLite, searches by normalized blind index across all 4 roles, rotates keys `v1 -> v2`, drops `v1`, and proves lookups still succeed.

### 3. CLI Usage

```bash
# Add an encrypted customer record
PYTHONPATH=src python3 -m pii_vault.cli add \
  --name "Alice Johnson" \
  --email "alice@example.com" \
  --ssn "123-45-6789" \
  --phone "+1-555-234-5678"

# Inspect raw SQLite storage (zero plaintext)
PYTHONPATH=src python3 -m pii_vault.cli inspect-raw

# Search via blind index with role-based masking
PYTHONPATH=src python3 -m pii_vault.cli lookup --email "ALICE@EXAMPLE.COM" --role support

# Rotate encryption & blind-index keys to a new version
PYTHONPATH=src python3 -m pii_vault.cli rotate-keys
```

### 4. Run the REST API

```bash
PYTHONPATH=src python3 -m pii_vault.api
```

Example requests:

```bash
# Create customer
curl -X POST http://127.0.0.1:5000/customers \
  -H "Content-Type: application/json" \
  -H "X-Role: admin" \
  -d '{"full_name":"Alice Johnson","email":"alice@example.com","ssn":"123-45-6789","phone":"+1-555-234-5678"}'

# Blind-index search as support
curl "http://127.0.0.1:5000/customers/search?email=alice@example.com" -H "X-Role: support"

# Rotate keys as admin
curl -X POST http://127.0.0.1:5000/admin/rotate-keys -H "X-Role: admin"
```

### 5. Run the Test Suite

```bash
pytest -v
```

### 6. Deploy Publicly (Render / Railway / Docker)

The repository includes `wsgi.py`, `Procfile`, `render.yaml`, and `Dockerfile` for one-click cloud hosting:

1. Push the latest commit to GitHub (`git push`).
2. On **Render** (`https://render.com`), click **New + → Blueprint** (or **Web Service**), connect `pratyaya470/pii-vault`, and deploy.
3. Render uses `render.yaml` (`gunicorn wsgi:app --bind 0.0.0.0:$PORT --workers 1 --threads 4`), seeds sample encrypted records on startup, and exposes a permanent `https://<your-app>.onrender.com/` URL.

