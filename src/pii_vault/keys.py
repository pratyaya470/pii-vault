"""Versioned master key management and HKDF subkey derivation."""

from __future__ import annotations

import base64
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEY_BYTES = 32  # 256-bit keys for AES-256-GCM and HMAC-SHA256
_VERSION_PATTERN = re.compile(r"^v(\d+)$")


class KeyError(ValueError):
    """Raised when key material is missing, malformed, or invalid."""


def _encode_key(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _decode_key(encoded: str) -> bytes:
    try:
        raw = base64.urlsafe_b64decode(encoded.encode("ascii"))
    except Exception as exc:  # pragma: no cover - defensive decode guard
        raise KeyError("Invalid base64 key material.") from exc
    if len(raw) != KEY_BYTES:
        raise KeyError(f"Expected {KEY_BYTES}-byte key, got {len(raw)} bytes.")
    return raw


@dataclass
class KeyRing:
    """Stores versioned master keys and derives purpose-separated subkeys.

    Each master key version derives independent 256-bit subkeys via HKDF-SHA256
    for field encryption (AES-256-GCM) and blind indexing (HMAC-SHA256), preventing
    cross-primitive key reuse.
    """

    active_version: str
    _keys: dict[str, bytes] = field(repr=False)

    def __post_init__(self) -> None:
        if not self._keys:
            raise KeyError("KeyRing requires at least one key version.")
        if self.active_version not in self._keys:
            raise KeyError(f"Active version '{self.active_version}' is not present in keys.")
        for version, raw in self._keys.items():
            if not _VERSION_PATTERN.match(version):
                raise KeyError(f"Invalid key version '{version}'; expected format like 'v1'.")
            if len(raw) != KEY_BYTES:
                raise KeyError(f"Key '{version}' must be {KEY_BYTES} bytes.")

    @classmethod
    def generate(cls, version: str = "v1") -> "KeyRing":
        """Create a new KeyRing with a randomly generated 256-bit master key."""
        return cls(active_version=version, _keys={version: os.urandom(KEY_BYTES)})

    @classmethod
    def from_mapping(cls, keys: Mapping[str, str], active_version: str) -> "KeyRing":
        """Build a KeyRing from version -> urlsafe-base64 key strings."""
        decoded = {version: _decode_key(b64) for version, b64 in keys.items()}
        return cls(active_version=active_version, _keys=decoded)

    @classmethod
    def from_json(cls, payload: str) -> "KeyRing":
        """Deserialize a KeyRing from a JSON string."""
        data = json.loads(payload)
        return cls.from_mapping(data["keys"], data["active_version"])

    @classmethod
    def load_file(cls, path: str | Path) -> "KeyRing":
        """Load a KeyRing from a JSON file on disk."""
        content = Path(path).read_text(encoding="utf-8")
        return cls.from_json(content)

    @classmethod
    def from_env(cls, env_var: str = "PII_VAULT_KEYSET") -> "KeyRing":
        """Load a KeyRing from a JSON-encoded environment variable."""
        raw = os.environ.get(env_var)
        if not raw:
            raise KeyError(f"Environment variable '{env_var}' is not set.")
        return cls.from_json(raw)

    def to_json(self) -> str:
        """Serialize the KeyRing to JSON."""
        data = {
            "active_version": self.active_version,
            "keys": {version: _encode_key(raw) for version, raw in sorted(self._keys.items())},
        }
        return json.dumps(data, indent=2)

    def save_file(self, path: str | Path) -> None:
        """Write the KeyRing to a JSON file with restrictive permissions (0600)."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(self.to_json() + "\n", encoding="utf-8")
        os.chmod(target, 0o600)

    @property
    def versions(self) -> list[str]:
        """Return sorted list of available key versions."""
        return sorted(self._keys.keys(), key=lambda v: int(v[1:]))

    def has_version(self, version: str) -> bool:
        return version in self._keys

    def add_new_version(self, version: str | None = None) -> str:
        """Generate a new key version and promote it to active_version."""
        if version is None:
            latest_num = max(int(v[1:]) for v in self._keys)
            version = f"v{latest_num + 1}"
        if not _VERSION_PATTERN.match(version):
            raise KeyError(f"Invalid key version '{version}'; expected format like 'v2'.")
        if version in self._keys:
            raise KeyError(f"Key version '{version}' already exists.")
        self._keys[version] = os.urandom(KEY_BYTES)
        self.active_version = version
        return version

    def drop_version(self, version: str) -> None:
        """Remove a retired key version after all records have been rotated."""
        if version == self.active_version:
            raise KeyError("Cannot drop the currently active key version.")
        if version not in self._keys:
            raise KeyError(f"Key version '{version}' does not exist.")
        del self._keys[version]

    def _derive_subkey(self, version: str, purpose: bytes) -> bytes:
        master_key = self._keys.get(version)
        if master_key is None:
            raise KeyError(f"Unknown key version '{version}'.")
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=KEY_BYTES,
            salt=version.encode("utf-8"),
            info=purpose,
        )
        return hkdf.derive(master_key)

    def derive_encryption_key(self, version: str | None = None) -> tuple[str, bytes]:
        """Derive the AES-256-GCM subkey for the specified (or active) version."""
        ver = version or self.active_version
        return ver, self._derive_subkey(ver, b"pii-vault:aes-256-gcm")

    def derive_blind_index_key(self, version: str | None = None) -> tuple[str, bytes]:
        """Derive the HMAC-SHA256 blind-index subkey for the specified (or active) version."""
        ver = version or self.active_version
        return ver, self._derive_subkey(ver, b"pii-vault:hmac-sha256-blind-index")
