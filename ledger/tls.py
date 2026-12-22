"""Offline mutual-TLS (mTLS) configuration and local PKI helpers for VERITAS validators."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import ipaddress
import os
from pathlib import Path
import ssl
from typing import Any, Sequence
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ledger.exceptions import ValidatorIdentityError, ValidatorTLSError


@dataclass(frozen=True)
class ValidatorMTLSConfig:
    """Configuration for strict mutual-TLS verification between coordinator and validators."""

    enabled: bool = False
    ca_cert_path: Path | None = None
    cert_path: Path | None = None
    key_path: Path | None = None

    def validate(self) -> None:
        """Validate required mTLS PEM artifacts eagerly when mTLS is enabled."""
        if not self.enabled:
            return
        missing = [
            label
            for label, val in (
                ("ca_cert_path", self.ca_cert_path),
                ("cert_path", self.cert_path),
                ("key_path", self.key_path),
            )
            if val is None or not Path(val).is_file()
        ]
        if missing:
            raise ValidatorTLSError(
                f"Validator mTLS is enabled, but required certificate/key file(s) are missing: {', '.join(missing)}."
            )
        # Verify PEM certificate and private key load cleanly together
        try:
            self.build_client_ssl_context()
        except ssl.SSLError as exc:
            raise ValidatorTLSError(f"Invalid mTLS certificate or private key configuration: {exc}") from exc

    def build_client_ssl_context(self) -> ssl.SSLContext:
        """Build a strict TLS >= 1.2 client SSLContext verifying validator certs and presenting client cert."""
        if not self.enabled:
            raise ValidatorTLSError("Cannot build client mTLS context when mTLS is disabled.")
        if self.ca_cert_path is None or self.cert_path is None or self.key_path is None:
            raise ValidatorTLSError("Incomplete mTLS client certificate paths.")
        ctx = ssl.create_default_context(
            ssl.Purpose.SERVER_AUTH,
            cafile=str(Path(self.ca_cert_path).resolve()),
        )
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.check_hostname = True
        ctx.load_cert_chain(
            certfile=str(Path(self.cert_path).resolve()),
            keyfile=str(Path(self.key_path).resolve()),
        )
        return ctx

    def build_uvicorn_ssl_kwargs(self) -> dict[str, Any]:
        """Build Uvicorn SSL keyword arguments enforcing client mTLS certificates."""
        self.validate()
        assert self.ca_cert_path is not None
        assert self.cert_path is not None
        assert self.key_path is not None
        return {
            "ssl_ca_certs": str(Path(self.ca_cert_path).resolve()),
            "ssl_certfile": str(Path(self.cert_path).resolve()),
            "ssl_keyfile": str(Path(self.key_path).resolve()),
            "ssl_cert_reqs": ssl.CERT_REQUIRED,
        }


def _atomic_write_bytes(path: Path, data: bytes, *, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    tmp = path.parent / f".tmp-{uuid.uuid4().hex}"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        try:
            os.chmod(path, mode)
        except OSError:
            pass
    except Exception:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
        raise


def _san_entries_for_host(common_name: str, host: str) -> x509.SubjectAlternativeName:
    names: list[x509.GeneralName] = [
        x509.DNSName("localhost"),
        x509.DNSName(common_name),
        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
    ]
    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj != ipaddress.ip_address("127.0.0.1"):
            names.append(x509.IPAddress(ip_obj))
    except ValueError:
        if host not in ("localhost", common_name):
            names.append(x509.DNSName(host))
    return x509.SubjectAlternativeName(names)


def _issue_signed_cert(
    *,
    common_name: str,
    host: str,
    ca_cert: x509.Certificate,
    ca_key: ec.EllipticCurvePrivateKey,
    extended_key_usages: list[x509.ObjectIdentifier],
    valid_days: int = 365,
) -> tuple[bytes, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=valid_days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=True,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage(extended_key_usages), critical=False)
        .add_extension(_san_entries_for_host(common_name, host), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return cert_pem, key_pem


def generate_cluster_mtls_pki(
    tls_dir: Path,
    *,
    validator_ids: Sequence[str],
    host: str = "127.0.0.1",
    overwrite: bool = False,
) -> dict[str, Path]:
    """Generate an offline private CA, validator mTLS certs, and coordinator client cert."""
    tls_dir = Path(tls_dir).resolve()
    ca_cert_path = tls_dir / "ca_cert.pem"
    ca_key_path = tls_dir / "ca_key.pem"
    coord_cert_path = tls_dir / "coordinator_cert.pem"
    coord_key_path = tls_dir / "coordinator_key.pem"

    if not overwrite and ca_cert_path.exists():
        raise ValidatorIdentityError(
            f"Cluster TLS PKI already exists in {tls_dir}; refusing silent overwrite."
        )

    ca_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    ca_subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "VERITAS Offline Ledger CA"),
            x509.NameAttribute(NameOID.COMMON_NAME, "veritas-offline-validator-ca"),
        ]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_subject)
        .issuer_name(ca_subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    _atomic_write_bytes(
        ca_cert_path,
        ca_cert.public_bytes(serialization.Encoding.PEM),
        mode=0o644,
    )
    _atomic_write_bytes(
        ca_key_path,
        ca_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
        mode=0o600,
    )

    coord_cert_pem, coord_key_pem = _issue_signed_cert(
        common_name="veritas-backend-coordinator",
        host=host,
        ca_cert=ca_cert,
        ca_key=ca_key,
        extended_key_usages=[ExtendedKeyUsageOID.CLIENT_AUTH],
    )
    _atomic_write_bytes(coord_cert_path, coord_cert_pem, mode=0o644)
    _atomic_write_bytes(coord_key_path, coord_key_pem, mode=0o600)

    paths: dict[str, Path] = {
        "ca_cert": ca_cert_path,
        "ca_key": ca_key_path,
        "coordinator_cert": coord_cert_path,
        "coordinator_key": coord_key_path,
    }
    for vid in validator_ids:
        v_cert_pem, v_key_pem = _issue_signed_cert(
            common_name=vid,
            host=host,
            ca_cert=ca_cert,
            ca_key=ca_key,
            extended_key_usages=[
                ExtendedKeyUsageOID.SERVER_AUTH,
                ExtendedKeyUsageOID.CLIENT_AUTH,
            ],
        )
        v_dir = tls_dir / vid
        v_cert_path = v_dir / "validator_cert.pem"
        v_key_path = v_dir / "validator_key.pem"
        _atomic_write_bytes(v_cert_path, v_cert_pem, mode=0o644)
        _atomic_write_bytes(v_key_path, v_key_pem, mode=0o600)
        paths[f"{vid}_cert"] = v_cert_path
        paths[f"{vid}_key"] = v_key_path

    return paths
