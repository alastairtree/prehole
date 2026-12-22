"""TLS: how backends are verified, and the local certificates prehole serves."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import ssl
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import truststore
from filelock import FileLock

from prehole.paths import Home
from prehole.profile import Backend, Listen

AUTO_NAME = "prehole"
_RENEW_BEFORE = timedelta(days=30)
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_DNS = re.compile(r"(\*\.)?[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?(\.[A-Za-z0-9_-]+)*")


class TlsError(Exception):
    """A certificate or key cannot be used; the message says what to do."""


@dataclass(frozen=True)
class CertInfo:
    name: str
    cert: Path
    key: Path
    not_after: datetime
    hosts: tuple[str, ...]
    self_signed: bool


def client_context(backend: Backend) -> ssl.SSLContext:
    """How to verify a backend: the system's trust store, plus the profile's `ca_file`."""
    if not backend.verify_tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    context = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if backend.ca_file:
        path = Path(backend.ca_file).expanduser()
        try:
            context.load_verify_locations(cafile=path)
        except FileNotFoundError:
            raise TlsError(f"ca_file {path} does not exist") from None
        except (OSError, ssl.SSLError):
            raise TlsError(f"ca_file {path} is not a readable PEM certificate") from None
    return context


def _read_info(name: str, cert_path: Path, key_path: Path) -> CertInfo:
    from cryptography import x509  # here: slow to import, and most never need it

    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    except FileNotFoundError:
        raise TlsError(f"certificate {cert_path} does not exist") from None
    except (OSError, ValueError):
        raise TlsError(f"{cert_path} is not a readable PEM certificate") from None
    try:
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        hosts = tuple(str(entry.value) for entry in names)
    except (x509.ExtensionNotFound, ValueError):
        hosts = ()
    try:
        cert.verify_directly_issued_by(cert)
        self_signed = True
    except Exception:  # not ours, whatever the reason
        self_signed = False
    return CertInfo(name, cert_path, key_path, cert.not_valid_after_utc, hosts, self_signed)


def list_certs(home: Home) -> list[CertInfo]:
    """The certificate pairs in the certs folder."""
    found = []
    for cert in sorted(home.certs.glob("*.pem")):
        key = cert.with_suffix(".key")
        if not key.is_file():
            continue
        try:
            found.append(_read_info(cert.stem, cert, key))
        except TlsError:
            continue
    return found


def _write_private(path: Path, data: bytes) -> None:
    handle, name = tempfile.mkstemp(dir=path.parent, prefix=".", suffix=".tmp")  # mode 0600
    temp = Path(name)
    try:
        with os.fdopen(handle, "wb") as file:
            file.write(data)
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


def generate_cert(
    home: Home,
    name: str = AUTO_NAME,
    hosts: Sequence[str] = ("localhost", "127.0.0.1", "::1"),
    days: int = 825,
) -> CertInfo:
    """Make a self-signed pair that clients can trust as its own CA.

    It is constrained to its own hosts, so whoever trusts it does not trust the key holder
    with any other site.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    if not _NAME.fullmatch(name):
        raise TlsError(f"{name!r} cannot name a certificate: use letters, digits, . _ -")
    if not hosts:
        raise TlsError("a certificate needs at least one host name or address")
    names: list[x509.GeneralName] = []
    permitted: list[x509.GeneralName] = []
    for host in dict.fromkeys(hosts):
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            if len(host) > 253 or not _DNS.fullmatch(host):
                raise TlsError(f"{host!r} is not a host name or IP address") from None
            names.append(x509.DNSName(host))
            permitted.append(x509.DNSName(host.removeprefix("*.")))
        else:
            names.append(x509.IPAddress(address))
            permitted.append(x509.IPAddress(ipaddress.ip_network(address)))

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"prehole {name}"[:64])])
    start = datetime.now(UTC) - timedelta(hours=1)  # for clocks that are a little behind
    identifier = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    usage = x509.KeyUsage(
        digital_signature=True,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=True,
        crl_sign=False,
        encipher_only=False,
        decipher_only=False,
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(usage, critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.NameConstraints(permitted, None), critical=True)
        .add_extension(identifier, critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(identifier),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    home.certs.mkdir(parents=True, exist_ok=True, mode=0o700)
    cert_path, key_path = home.certs / f"{name}.pem", home.certs / f"{name}.key"
    _write_private(
        key_path,
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )
    _write_private(cert_path, cert.public_bytes(serialization.Encoding.PEM))
    return _read_info(name, cert_path, key_path)


def _refuse_password() -> str:
    raise TlsError("the private key is encrypted: prehole needs an unencrypted key")


def _server_context(cert: Path, key: Path | None) -> ssl.SSLContext:
    info = _read_info(cert.stem, cert, key or cert)
    if info.not_after <= datetime.now(UTC):
        raise TlsError(f"certificate {cert} expired on {info.not_after:%Y-%m-%d}")
    if key is not None and not key.is_file():
        raise TlsError(f"private key {key} does not exist")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        context.load_cert_chain(cert, key, password=_refuse_password)
    except (OSError, ssl.SSLError):
        if key is None:
            raise TlsError(f"{cert} holds no private key: set listen.key") from None
        raise TlsError(f"{key} is not the private key of {cert}, or is not a PEM key") from None
    return context


def _machine_names() -> list[str]:
    name = socket.gethostname().rstrip(".")
    return [name] if len(name) <= 253 and _DNS.fullmatch(name) else []


def _auto_pair(home: Home, external: bool) -> CertInfo:
    wanted = ["localhost", "127.0.0.1", "::1", *(_machine_names() if external else [])]
    home.certs.mkdir(parents=True, exist_ok=True, mode=0o700)
    # two proxies starting at once must not write halves of different pairs
    with FileLock(home.certs / ".lock"):
        cert, key = home.certs / f"{AUTO_NAME}.pem", home.certs / f"{AUTO_NAME}.key"
        kept: tuple[str, ...] = ()
        try:
            _server_context(cert, key)
            info = _read_info(AUTO_NAME, cert, key)
        except TlsError:
            pass
        else:
            kept = info.hosts
            fresh = info.not_after - datetime.now(UTC) > _RENEW_BEFORE
            if fresh and set(wanted) <= set(info.hosts):
                return info
        return generate_cert(home, AUTO_NAME, [*wanted, *kept])


def local_context(listen: Listen, home: Home) -> ssl.SSLContext:
    """The server side of a proxy's https listener."""
    if listen.cert == "auto":
        pair = _auto_pair(home, listen.external)
        return _server_context(pair.cert, pair.key)
    value = Path(listen.cert).expanduser()
    is_path = "/" in listen.cert or os.sep in listen.cert
    if is_path or value.suffix.lower() in (".pem", ".crt", ".cer"):
        return _server_context(value, Path(listen.key).expanduser() if listen.key else None)
    cert, key = home.certs / f"{listen.cert}.pem", home.certs / f"{listen.cert}.key"
    if not cert.is_file():
        raise TlsError(f"there is no certificate named {listen.cert!r} in {home.certs}")
    return _server_context(cert, key)
