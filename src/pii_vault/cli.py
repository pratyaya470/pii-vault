"""Rich CLI for managing PII Vault, inspecting ciphertext at rest, and rotating keys."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from pii_vault.db import CustomerVault
from pii_vault.keys import KeyRing
from pii_vault.masking import Role

app = typer.Typer(
    name="pii-vault",
    help="Field-level AES-256-GCM encryption, HMAC blind indexing, and dynamic PII masking CLI.",
    no_args_is_help=True,
)
console = Console()

DEFAULT_DATA_DIR = Path(".pii_vault_data")


def _open_vault(data_dir: Path) -> CustomerVault:
    keyset_path = data_dir / "keyset.json"
    db_path = data_dir / "vault.db"
    if keyset_path.exists():
        keyring = KeyRing.load_file(keyset_path)
    else:
        keyring = KeyRing.generate("v1")
        keyring.save_file(keyset_path)
    return CustomerVault(db_path, keyring)


def _render_records_table(title: str, records: list[dict]) -> None:
    table = Table(title=title, show_lines=True)
    table.add_column("ID", style="cyan", max_width=10)
    table.add_column("Name")
    table.add_column("Email")
    table.add_column("SSN")
    table.add_column("Phone")
    table.add_column("Key", style="magenta")
    table.add_column("Role", style="green")

    for rec in records:
        table.add_row(
            rec["id"][:8] + "...",
            rec["full_name"],
            rec["email"],
            rec["ssn"],
            rec["phone"],
            rec["key_version"],
            rec["viewed_as_role"],
        )
    console.print(table)


@app.command()
def add(
    full_name: str = typer.Option(..., "--name", help="Customer full name"),
    email: str = typer.Option(..., "--email", help="Customer email address"),
    ssn: str = typer.Option(..., "--ssn", help="Customer SSN"),
    phone: str = typer.Option(..., "--phone", help="Customer phone number"),
    data_dir: Path = typer.Option(DEFAULT_DATA_DIR, "--data-dir", help="Vault data directory"),
) -> None:
    """Encrypt and store a new customer record."""
    with _open_vault(data_dir) as vault:
        record = vault.create_customer(
            full_name=full_name,
            email=email,
            ssn=ssn,
            phone=phone,
            actor_role=Role.ADMIN,
        )
    _render_records_table("Stored Customer (Admin View)", [record])


@app.command()
def lookup(
    email: Optional[str] = typer.Option(None, "--email", help="Search by email (blind index)"),
    ssn: Optional[str] = typer.Option(None, "--ssn", help="Search by SSN (blind index)"),
    role: Role = typer.Option(Role.ANALYST, "--role", help="Viewer role for dynamic masking"),
    data_dir: Path = typer.Option(DEFAULT_DATA_DIR, "--data-dir", help="Vault data directory"),
) -> None:
    """Search encrypted records using HMAC blind indexes with role-based masking."""
    if not email and not ssn:
        console.print("[red]Provide either --email or --ssn.[/red]")
        raise typer.Exit(code=1)

    with _open_vault(data_dir) as vault:
        matches = (
            vault.find_by_email(email, role=role)
            if email
            else vault.find_by_ssn(ssn or "", role=role)
        )

    if not matches:
        console.print("[yellow]No matching records found.[/yellow]")
        return
    _render_records_table(f"Blind-Index Search Results (Role: {role.value})", matches)


@app.command("inspect-raw")
def inspect_raw(
    data_dir: Path = typer.Option(DEFAULT_DATA_DIR, "--data-dir", help="Vault data directory"),
) -> None:
    """Display raw SQLite rows to verify zero plaintext PII is stored on disk."""
    with _open_vault(data_dir) as vault:
        rows = vault.dump_raw_rows()

    table = Table(title="Raw SQLite Rows (At-Rest Ciphertext & Blind Indexes)", show_lines=True)
    table.add_column("ID", max_width=10)
    table.add_column("email_enc (AES-GCM)", max_width=28)
    table.add_column("email_bidx (HMAC-SHA256)", max_width=28)
    table.add_column("ssn_enc (AES-GCM)", max_width=28)
    table.add_column("Key")

    for row in rows:
        table.add_row(
            row["id"][:8] + "...",
            row["email_enc"][:26] + "...",
            row["email_bidx"][:26] + "...",
            row["ssn_enc"][:26] + "...",
            row["key_version"],
        )
    console.print(table)


@app.command("rotate-keys")
def rotate_keys(
    new_version: Optional[str] = typer.Option(None, "--version", help="Target key version (e.g. v2)"),
    data_dir: Path = typer.Option(DEFAULT_DATA_DIR, "--data-dir", help="Vault data directory"),
) -> None:
    """Rotate encryption and blind-index keys and re-encrypt all database rows."""
    keyset_path = data_dir / "keyset.json"
    with _open_vault(data_dir) as vault:
        result = vault.rotate_keys(new_version=new_version, actor_role=Role.ADMIN)
        vault.keyring.save_file(keyset_path)

    console.print(
        f"[green]Rotated {result['rotated']} record(s) to key {result['target_version']} "
        f"(skipped {result['skipped']}).[/green]"
    )


@app.command()
def demo() -> None:
    """Run a self-contained in-memory walkthrough of encryption, blind indexing, masking, and rotation."""
    keyring = KeyRing.generate("v1")
    with CustomerVault(":memory:", keyring) as vault:
        console.print("[bold cyan]1. Inserting sample customer records under key v1...[/bold cyan]")
        vault.create_customer(
            full_name="Alice Johnson",
            email="Alice.Johnson@example.com",
            ssn="123-45-6789",
            phone="+1-555-234-5678",
        )
        vault.create_customer(
            full_name="Bob Martinez",
            email="bob.martinez@corp.org",
            ssn="987-65-4321",
            phone="+1-555-876-5432",
        )

        raw_rows = vault.dump_raw_rows()
        raw_table = Table(title="2. Raw Database Storage (Zero Plaintext)", show_lines=True)
        raw_table.add_column("ID", max_width=10)
        raw_table.add_column("email_enc", max_width=30)
        raw_table.add_column("email_bidx", max_width=30)
        raw_table.add_column("key_version")
        for row in raw_rows:
            raw_table.add_row(
                row["id"][:8] + "...",
                row["email_enc"][:28] + "...",
                row["email_bidx"][:28] + "...",
                row["key_version"],
            )
        console.print(raw_table)

        console.print(
            "\n[bold cyan]3. Searching by normalized blind index ('alice.johnson@example.com') across roles:[/bold cyan]"
        )
        for role in (Role.ADMIN, Role.SUPPORT, Role.ANALYST, Role.AUDITOR):
            matches = vault.find_by_email("alice.johnson@example.com", role=role)
            _render_records_table(f"Role: {role.value}", matches)

        console.print("\n[bold cyan]4. Rotating master keys from v1 -> v2...[/bold cyan]")
        rotation_stats = vault.rotate_keys(actor_role=Role.ADMIN)
        console.print(f"[green]Rotation complete: {rotation_stats}[/green]")
        keyring.drop_version("v1")

        post_rotation = vault.find_by_ssn("123456789", role=Role.SUPPORT)
        _render_records_table("5. Blind-Index SSN Lookup After Dropping v1 Key", post_rotation)


if __name__ == "__main__":  # pragma: no cover
    app()
