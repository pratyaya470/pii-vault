"""Security and unit tests for KeyRing, FieldCipher, and blind indexing."""

from __future__ import annotations

import pytest

from pii_vault.crypto import DecryptionError, FieldCipher, compute_blind_index
from pii_vault.keys import KeyError as VaultKeyError
from pii_vault.keys import KeyRing


def test_hkdf_derives_independent_subkeys() -> None:
    keyring = KeyRing.generate("v1")
    _, enc_key = keyring.derive_encryption_key("v1")
    _, bidx_key = keyring.derive_blind_index_key("v1")
    assert len(enc_key) == 32
    assert len(bidx_key) == 32
    assert enc_key != bidx_key


def test_keyring_json_roundtrip_and_rotation_versions() -> None:
    keyring = KeyRing.generate("v1")
    new_ver = keyring.add_new_version()
    assert new_ver == "v2"
    assert keyring.active_version == "v2"

    restored = KeyRing.from_json(keyring.to_json())
    assert restored.active_version == "v2"
    assert restored.versions == ["v1", "v2"]
    assert restored.derive_encryption_key("v1") == keyring.derive_encryption_key("v1")


def test_cannot_drop_active_key_version() -> None:
    keyring = KeyRing.generate("v1")
    with pytest.raises(VaultKeyError):
        keyring.drop_version("v1")


def test_aes_gcm_roundtrip_and_unique_nonces() -> None:
    keyring = KeyRing.generate("v1")
    cipher = FieldCipher(keyring)
    aad = "customers:email:row-1"

    ct1 = cipher.encrypt("alice@example.com", aad_context=aad)
    ct2 = cipher.encrypt("alice@example.com", aad_context=aad)

    assert ct1 != ct2  # Fresh 96-bit nonce prevents deterministic ciphertext leakage
    assert ct1.startswith("enc:v1:")
    assert cipher.decrypt(ct1, aad_context=aad) == "alice@example.com"
    assert cipher.decrypt(ct2, aad_context=aad) == "alice@example.com"


def test_aad_prevents_ciphertext_transplantation() -> None:
    keyring = KeyRing.generate("v1")
    cipher = FieldCipher(keyring)

    token = cipher.encrypt("123-45-6789", aad_context="customers:ssn:row-1")

    # Swapping into another row or another column must fail authentication
    with pytest.raises(DecryptionError):
        cipher.decrypt(token, aad_context="customers:ssn:row-2")
    with pytest.raises(DecryptionError):
        cipher.decrypt(token, aad_context="customers:email:row-1")


def test_ciphertext_tampering_detected() -> None:
    keyring = KeyRing.generate("v1")
    cipher = FieldCipher(keyring)
    token = cipher.encrypt("sensitive-value", aad_context="customers:email:row-1")

    prefix, ver, b64_payload = token.split(":", 2)
    flipped_char = "A" if b64_payload[10] != "A" else "B"
    tampered = f"{prefix}:{ver}:{b64_payload[:10]}{flipped_char}{b64_payload[11:]}"

    with pytest.raises(DecryptionError):
        cipher.decrypt(tampered, aad_context="customers:email:row-1")


def test_blind_index_normalization_and_domain_separation() -> None:
    keyring = KeyRing.generate("v1")

    idx_a = compute_blind_index("email", "  Alice.Smith@Example.COM ", keyring=keyring)
    idx_b = compute_blind_index("email", "alice.smith@example.com", keyring=keyring)
    assert idx_a == idx_b

    ssn_a = compute_blind_index("ssn", "123-45-6789", keyring=keyring)
    ssn_b = compute_blind_index("ssn", "123456789", keyring=keyring)
    assert ssn_a == ssn_b

    # Same normalized value across different fields must not collide
    same_val_email = compute_blind_index("email", "shared-token", keyring=keyring)
    same_val_name = compute_blind_index("full_name", "shared-token", keyring=keyring)
    assert same_val_email != same_val_name
