"""PII Vault: Field-level encryption, blind indexing, and dynamic PII masking."""

from pii_vault.crypto import FieldCipher, compute_blind_index, normalize_field
from pii_vault.db import CustomerVault
from pii_vault.keys import KeyRing
from pii_vault.masking import Role, mask_customer_record, mask_value

__all__ = [
    "CustomerVault",
    "FieldCipher",
    "KeyRing",
    "Role",
    "compute_blind_index",
    "mask_customer_record",
    "mask_value",
    "normalize_field",
]
