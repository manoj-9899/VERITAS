"""Automated tests for VERITAS desktop PQC key generation, encrypted vault, and PySide6 UI."""

from __future__ import annotations

import base64
import json
import os
import stat
from pathlib import Path

import pytest

from backend.app.schemas.recipient import RecipientCreateRequest
from crypto_engine.hashing import public_key_fingerprint
from crypto_engine.kem import (
    PUBLIC_KEY_BYTES as KEM_PK_BYTES,
    SECRET_KEY_BYTES as KEM_SK_BYTES,
    decapsulate,
    encapsulate,
)
from crypto_engine.signatures import (
    PUBLIC_KEY_BYTES as DSA_PK_BYTES,
    SECRET_KEY_BYTES as DSA_SK_BYTES,
    sign_bytes,
    verify_bytes,
)
from desktop.app.config import DesktopConfig, default_linux_data_dir
from desktop.app.exceptions import (
    InvalidPassphraseError,
    VaultAlreadyExistsError,
    VaultCorruptedError,
    VaultError,
    VaultLockedError,
)
from desktop.app.vault import (
    KDF_ALGORITHM,
    PUBLIC_IDENTITY_VERSION,
    VAULT_FORMAT_VERSION,
    Argon2idParams,
    KeyVaultManager,
)


def _fast_test_params() -> Argon2idParams:
    """Fast Argon2id settings for unit tests while exercising real Argon2id."""
    return Argon2idParams(time_cost=1, memory_cost=8192, parallelism=1)


def test_linux_xdg_default_data_dir_outside_repo(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg_data"))
    resolved = default_linux_data_dir()
    assert resolved == (tmp_path / "xdg_data" / "veritas-desktop").resolve()


def test_vault_creation_pqc_keygen_fingerprints_and_permissions(tmp_path: Path) -> None:
    cfg = DesktopConfig(data_dir=tmp_path / "vault_dir")
    manager = KeyVaultManager(cfg)  # Uses default production Argon2id params

    unlocked = manager.create_identity("StrongVaultPass!2026")
    assert manager.vault_exists()
    assert manager.is_unlocked()

    # Key sizes and real ML-KEM-768 / ML-DSA-65 cryptographic usability
    assert len(unlocked.kem_keypair.public_key) == KEM_PK_BYTES
    assert len(unlocked.kem_keypair.secret_key) == KEM_SK_BYTES
    assert len(unlocked.dsa_keypair.public_key) == DSA_PK_BYTES
    assert len(unlocked.dsa_keypair.secret_key) == DSA_SK_BYTES

    ct, ss1 = encapsulate(unlocked.kem_keypair.public_key)
    ss2 = decapsulate(unlocked.kem_keypair.secret_key, ct)
    assert ss1 == ss2

    sig = sign_bytes(unlocked.dsa_keypair.secret_key, b"desktop-key-check")
    assert verify_bytes(unlocked.dsa_keypair.public_key, b"desktop-key-check", sig)

    # Fingerprints match crypto_engine SHA-256 implementation
    assert unlocked.metadata.kem_key_fingerprint == public_key_fingerprint(
        unlocked.kem_keypair.public_key
    )
    assert unlocked.metadata.dsa_key_fingerprint == public_key_fingerprint(
        unlocked.dsa_keypair.public_key
    )

    # Restrictive Linux permissions (0700 dir, 0600 vault file)
    dir_mode = stat.S_IMODE(os.stat(cfg.resolved_data_dir).st_mode)
    file_mode = stat.S_IMODE(os.stat(manager.vault_path).st_mode)
    assert dir_mode == 0o700
    assert file_mode == 0o600

    # Plaintext private keys and passphrase must NEVER appear on disk
    vault_raw = manager.vault_path.read_text(encoding="utf-8")
    assert "StrongVaultPass!2026" not in vault_raw
    assert base64.b64encode(unlocked.kem_keypair.secret_key).decode("ascii") not in vault_raw
    assert base64.b64encode(unlocked.dsa_keypair.secret_key).decode("ascii") not in vault_raw
    assert unlocked.kem_keypair.secret_key.hex() not in vault_raw
    assert unlocked.dsa_keypair.secret_key.hex() not in vault_raw

    # Atomic write left no stray .tmp files
    assert [p.name for p in cfg.resolved_data_dir.iterdir()] == ["identity_vault.json"]

    # Creating again without protected reset is rejected
    with pytest.raises(VaultAlreadyExistsError):
        manager.create_identity("AnotherPassphrase!2026")


def test_unlock_wrong_passphrase_lock_and_tamper_detection(tmp_path: Path) -> None:
    cfg = DesktopConfig(data_dir=tmp_path / "vault_dir")
    manager = KeyVaultManager(cfg, argon2_params=_fast_test_params())

    created = manager.create_identity("CorrectPassphrase#1")
    expected_kem_sk = created.kem_keypair.secret_key
    expected_dsa_sk = created.dsa_keypair.secret_key

    # Lock clears unlocked state
    manager.lock()
    assert not manager.is_unlocked()
    with pytest.raises(VaultLockedError):
        manager.get_unlocked_identity()

    # Wrong passphrase rejected
    with pytest.raises(InvalidPassphraseError):
        manager.unlock("WrongPassphrase#9")
    assert not manager.is_unlocked()

    # Correct passphrase unlocks exact private keys
    unlocked = manager.unlock("CorrectPassphrase#1")
    assert manager.is_unlocked()
    assert unlocked.kem_keypair.secret_key == expected_kem_sk
    assert unlocked.dsa_keypair.secret_key == expected_dsa_sk
    manager.lock()

    # Tampering with vault metadata or ciphertext fails validation/authentication
    original_doc = json.loads(manager.vault_path.read_text(encoding="utf-8"))

    # 1. Tamper with authenticated metadata (e.g., identity_id)
    bad_meta = dict(original_doc)
    bad_meta["identity_id"] = "tampered-id"
    manager.vault_path.write_text(json.dumps(bad_meta), encoding="utf-8")
    with pytest.raises(InvalidPassphraseError):
        manager.unlock("CorrectPassphrase#1")

    # 2. Tamper with ciphertext bytes
    bad_ct = dict(original_doc)
    ct_bytes = bytearray(base64.b64decode(bad_ct["ciphertext_b64"]))
    ct_bytes[0] ^= 0xFF
    bad_ct["ciphertext_b64"] = base64.b64encode(bytes(ct_bytes)).decode("ascii")
    manager.vault_path.write_text(json.dumps(bad_ct), encoding="utf-8")
    with pytest.raises(InvalidPassphraseError):
        manager.unlock("CorrectPassphrase#1")

    # 3. Invalid vault version or KDF metadata rejected
    bad_ver = dict(original_doc)
    bad_ver["version"] = "unknown-v99"
    manager.vault_path.write_text(json.dumps(bad_ver), encoding="utf-8")
    with pytest.raises(VaultCorruptedError):
        manager.unlock("CorrectPassphrase#1")

    bad_kdf = dict(original_doc)
    bad_kdf["kdf_algorithm"] = "MD5"
    manager.vault_path.write_text(json.dumps(bad_kdf), encoding="utf-8")
    with pytest.raises(VaultCorruptedError):
        manager.get_public_metadata()


def test_public_identity_export_and_backend_schema_compatibility(tmp_path: Path) -> None:
    cfg = DesktopConfig(data_dir=tmp_path / "vault_dir")
    manager = KeyVaultManager(cfg, argon2_params=_fast_test_params())
    unlocked = manager.create_identity("ExportTestPass!99")

    export_path = tmp_path / "exports" / "veritas_public_identity.json"
    written = manager.export_public_identity_file(export_path)
    assert written.is_file()

    exported = json.loads(written.read_text(encoding="utf-8"))
    assert exported["identity_version"] == PUBLIC_IDENTITY_VERSION
    assert exported["vault_version"] == VAULT_FORMAT_VERSION
    assert exported["kem_algorithm"] == "ML-KEM-768"
    assert exported["dsa_algorithm"] == "ML-DSA-65"
    assert exported["kem_key_fingerprint"] == unlocked.metadata.kem_key_fingerprint
    assert exported["dsa_key_fingerprint"] == unlocked.metadata.dsa_key_fingerprint
    assert exported["key_generated_at"] == unlocked.metadata.created_at

    # Ensure zero private keys, passphrase, or encrypted vault fields in export
    exported_text = json.dumps(exported)
    assert "ExportTestPass!99" not in exported_text
    assert "ciphertext_b64" not in exported_text
    assert "kem_secret_key" not in exported_text
    assert "dsa_secret_key" not in exported_text
    assert base64.b64encode(unlocked.kem_keypair.secret_key).decode("ascii") not in exported_text
    assert base64.b64encode(unlocked.dsa_keypair.secret_key).decode("ascii") not in exported_text

    # Compatible directly with backend POST /api/recipients RecipientCreateRequest
    reg_req = RecipientCreateRequest(
        recipient_code="REC-DESK-01",
        full_name="Desktop Recipient",
        **exported["registration_payload"],
    )
    assert reg_req.kem_algorithm == "ML-KEM-768"
    assert reg_req.dsa_algorithm == "ML-DSA-65"


def test_protected_reset_and_passphrase_policy(tmp_path: Path) -> None:
    cfg = DesktopConfig(data_dir=tmp_path / "vault_dir")
    manager = KeyVaultManager(cfg, argon2_params=_fast_test_params())

    with pytest.raises(InvalidPassphraseError):
        manager.create_identity("short")

    first = manager.create_identity("FirstPassphrase!1")

    with pytest.raises(VaultError):
        manager.reset_identity("SecondPassphrase!2", confirmation_text="wrong")

    second = manager.reset_identity("SecondPassphrase!2", confirmation_text="RESET")
    assert second.metadata.identity_id != first.metadata.identity_id
    assert second.metadata.kem_key_fingerprint != first.metadata.kem_key_fingerprint


def test_pyside6_desktop_window_screens_and_autolock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")

    from desktop.main import create_desktop_app

    cfg = DesktopConfig(data_dir=tmp_path / "qt_vault")
    manager = KeyVaultManager(cfg, argon2_params=_fast_test_params())
    app, window = create_desktop_app([], vault_manager=manager)

    try:
        assert window.windowTitle() == "VERITAS — Recipient Desktop Client"
        assert "Not Created" in window.vault_badge.text()
        assert window.overview_screen.primary_action_btn.text() == "Create Vault && Keys"
        window.overview_screen.primary_action_btn.click()
        assert window.stack.currentWidget() is window.keys_screen

        # Navigate across all 5 initial navigation screens
        for key in ("overview", "keys", "import", "decrypted", "settings"):
            window.navigate_to(key)

        # Create vault via KeysScreen UI controls
        window.navigate_to("keys")
        window.keys_screen.new_pass_input.setText("UiVaultPass!2026")
        window.keys_screen.confirm_pass_input.setText("UiVaultPass!2026")
        window.keys_screen.create_btn.click()

        assert manager.is_unlocked()
        assert "Unlocked" in window.vault_badge.text()
        assert window.overview_screen.primary_action_btn.text() == "Bind Recipient UUID"

        # Collapsible technical sections start collapsed and expand cleanly on toggle
        assert not window.keys_screen.fp_details_section.toggle_btn.isChecked()
        window.keys_screen.fp_details_section.toggle_btn.click()
        assert window.keys_screen.fp_details_section.toggle_btn.isChecked()
        assert not window.import_screen.meta_card.isVisibleTo(window.import_screen)

        window.navigate_to("verify")
        assert not window.verify_screen.auth_key_input.isVisibleTo(window.verify_screen)
        window.verify_screen.use_hmac_toggle.setChecked(True)
        assert window.verify_screen.auth_key_input.isVisibleTo(window.verify_screen)
        window.verify_screen.auth_key_input.setText("secret-hmac")
        window.verify_screen.use_hmac_toggle.setChecked(False)
        assert window.verify_screen.auth_key_input.text() == ""
        window.navigate_to("keys")

        meta = manager.get_public_metadata()
        assert meta.kem_key_fingerprint in window.keys_screen.kem_fp_row.value_label.text()
        assert meta.dsa_key_fingerprint in window.keys_screen.dsa_fp_row.value_label.text()

        # Bind Recipient UUID -> Overview primary action advances to Import Document Package
        window.keys_screen.recipient_id_input.setText("11111111-1111-4111-8111-111111111111")
        window.keys_screen.bind_btn.click()
        assert window.overview_screen.primary_action_btn.text() == "Import Document Package"
        window.navigate_to("overview")
        window.overview_screen.primary_action_btn.click()
        assert window.stack.currentWidget() is window.import_screen
        window.navigate_to("keys")

        # Lock via UI button
        window.keys_screen.lock_btn.click()
        assert not manager.is_unlocked()
        assert "Locked" in window.vault_badge.text()

        # Wrong passphrase via UI
        window.keys_screen.unlock_pass_input.setText("WrongUiPass")
        window.keys_screen.unlock_btn.click()
        assert not manager.is_unlocked()
        assert "incorrect passphrase" in window.keys_screen.feedback_label.text().lower()

        # Correct passphrase via UI
        window.keys_screen.unlock_pass_input.setText("UiVaultPass!2026")
        window.keys_screen.unlock_btn.click()
        assert manager.is_unlocked()

        # Closing window auto-locks vault
        window.close()
        assert not manager.is_unlocked()
        assert manager.argon2_params.time_cost == 1
        assert KDF_ALGORITHM == "Argon2id"
    finally:
        window.deleteLater()
        app.processEvents()
