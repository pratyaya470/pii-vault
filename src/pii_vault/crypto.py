"""Authenticated field-level encryption (AES-256-GCM) and HMAC blind indexing."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pii_vault.keys import KeyRing

NONCE_BYTES = 12  # 96-bit standard nonce for AES-GCM
_TOKEN_PREFIX = "enc"
_BIDX_PREFIX = "bidx"


class DecryptionError(ValueError):
    """Raised when ciphertext is malformed, tampered with, or AAD/key mismatch occurs."""


def normalize_field(field_name: str, value: str) -> str:
    """Canonicalize PII inputs before computing a blind index.

    Ensures equivalent representations (e.g., mixed-case email or formatted SSN)
    produce identical blind index tokens.
    """
    cleaned = value.strip()
    if field_name == "email":
        return cleaned.lower()
    if field_name in {"ssn", "phone"}:
        return re.sub(r"\D", "", cleaned)
    return cleaned


class FieldCipher:
    """Encrypts and decrypts individual database fields using AES-256-GCM."""

    def __init__(self, keyring: KeyRing) -> None:
        self.keyring = keyring

    def encrypt(
        self,
        plaintext: str,
        *,
        aad_context: str,
        version: str | None = None,
    ) -> str:
        """Encrypt a string field with AES-256-GCM bound to `aad_context`.

        Token format: `enc:<key_version>:<urlsafe_b64(nonce + ciphertext + tag)>`
        """
        ver, enc_key = self.keyring.derive_encryption_key(version)
        nonce = os.urandom(NONCE_BYTES)
        aesgcm = AESGCM(enc_key)
        ciphertext = aesgcm.encrypt(
            nonce,
            plaintext.encode("utf-8"),
            aad_context.encode("utf-8"),
        )
        encoded = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
        return f"{_TOKEN_PREFIX}:{ver}:{encoded}"

    def decrypt(self, token: str, *, aad_context: str) -> str:
        """Decrypt and authenticate an encrypted field token."""
        parts = token.split(":", 2)
        if len(parts) != 3 or parts[0] != _TOKEN_PREFIX:
            raise DecryptionError("Malformed encrypted field token.")

        _, version, encoded = parts
        if not self.keyring.has_version(version):
            raise DecryptionError(f"Key version '{version}' is not available in KeyRing.")

        try:
            raw = base64.urlsafe_b64decode(encoded.encode("ascii"))
        except Exception as exc:
            raise DecryptionError("Invalid base64 ciphertext payload.") from exc

        if len(raw) <= NONCE_BYTES:
            raise DecryptionError("Ciphertext payload is truncated.")

        nonce = raw[:NONCE_BYTES]
        ciphertext = raw[NONCE_BYTES:]
        _, enc_key = self.keyring.derive_encryption_key(version)

        try:
            plaintext = AESGCM(enc_key).decrypt(
                nonce,
                ciphertext,
                aad_context.encode("utf-8"),
            )
        except InvalidTag as exc:
            raise DecryptionError(
                "Authentication failed: ciphertext or AAD context was tampered with or wrong key."
            ) from exc

        return plaintext.decode("utf-8")

    @staticmethod
    def extract_version(token: str) -> str:
        """Return the key version embedded in an encrypted field token."""
        parts = token.split(":", 2)
        if len(parts) != 3 or parts[0] != _TOKEN_PREFIX:
            raise DecryptionError("Malformed encrypted field token.")
        return parts[1]


def compute_blind_index(
    field_name: str,
    value: str,
    *,
    keyring: KeyRing,
    version: str | None = None,
) -> str:
    """Compute a deterministic, domain-separated HMAC-SHA256 blind index.

    Domain separation (`<field_name>:<normalized_value>`) guarantees that identical
    values in different columns do not share the same blind index.
    """
    normalized = normalize_field(field_name, value)
    if not normalized:
        raise ValueError(f"Cannot compute blind index for empty '{field_name}' value.")

    ver, bidx_key = keyring.derive_blind_index_key(version)
    message = f"{field_name}:{normalized}".encode("utf-8")
    digest = hmac.new(bidx_key, message, hashlib.sha256).hexdigest()
    return f"{_BIDX_PREFIX}:{ver}:{digest}"
