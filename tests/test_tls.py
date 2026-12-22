import contextlib
import os
import socket
import ssl
import stat
import sys
from datetime import UTC, datetime, timedelta

import aiohttp
import pytest
from aiohttp import web
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from prehole import tls
from prehole.net import new_session
from prehole.paths import Home
from prehole.profile import Backend, Listen


@pytest.fixture
def home(tmp_path):
    return Home(tmp_path).ensure()


async def serve(context: ssl.SSLContext):
    async def hello(request):
        return web.Response(text="hello")

    app = web.Application()
    app.router.add_get("/", hello)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=context)
    await site.start()
    return runner, runner.addresses[0][1]


async def get(backend: Backend, url: str) -> str:
    async with new_session(backend) as session, session.get(url) as response:
        return await response.text()


async def test_auto_pair_is_trusted_through_ca_file(home):
    runner, port = await serve(tls.local_context(Listen(https=True), home))
    try:
        cert = home.certs / "prehole.pem"
        url = f"https://127.0.0.1:{port}/"
        with pytest.raises(aiohttp.ClientConnectorCertificateError):
            await get(Backend(), url)
        assert await get(Backend(ca_file=str(cert)), url) == "hello"
        assert await get(Backend(ca_file=str(cert)), f"https://localhost:{port}/") == "hello"
        assert await get(Backend(verify_tls=False), url) == "hello"
        # a tool given SSL_CERT_FILE, with the strict checks of newer Pythons
        strict = ssl.create_default_context(cafile=str(cert))
        strict.verify_flags |= ssl.VERIFY_X509_STRICT
        async with aiohttp.ClientSession() as session, session.get(url, ssl=strict) as response:
            assert response.status == 200
    finally:
        await runner.cleanup()


async def test_ca_file_adds_to_the_system_store(home, monkeypatch):
    # two private CAs: one stands for the system's store, one is the profile's ca_file
    system = tls.generate_cert(home, "system")
    extra = tls.generate_cert(home, "extra")
    monkeypatch.setenv("SSL_CERT_FILE", str(system.cert))
    # SSL_CERT_FILE only stands in for the system's store where OpenSSL is what reads it
    for pair in (system, extra) if sys.platform == "linux" else (extra,):
        runner, port = await serve(tls.local_context(Listen(cert=pair.name), home))
        try:
            url = f"https://127.0.0.1:{port}/"
            assert await get(Backend(ca_file=str(extra.cert)), url) == "hello"
        finally:
            await runner.cleanup()


def test_generated_certificate(home):
    info = tls.generate_cert(home, "dev", ("dev.localhost", "10.0.0.1"), days=30)
    assert info.hosts == ("dev.localhost", "10.0.0.1") and info.self_signed
    assert timedelta(days=29) < info.not_after - datetime.now(UTC) <= timedelta(days=30)
    if os.name == "posix":
        assert stat.S_IMODE(info.key.stat().st_mode) == 0o600
    assert tls.list_certs(home) == [info]
    for bad in ("../x", ""):
        with pytest.raises(tls.TlsError):
            tls.generate_cert(home, bad)
    with pytest.raises(tls.TlsError):
        tls.generate_cert(home, "x", ("not a host",))


def test_trusting_it_does_not_trust_other_sites(home):
    """Whoever reads the key cannot mint certificates for other names."""
    info = tls.generate_cert(home)
    ca = x509.load_pem_x509_certificate(info.cert.read_bytes())
    ca_key = serialization.load_pem_private_key(info.key.read_bytes(), None)
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([]))
        .issuer_name(ca.subject)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("example.com")]), critical=True)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()),  # ty: ignore
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())  # ty: ignore[invalid-argument-type]
    )
    cert_path, key_path = home.certs / "leaf.crt", home.certs / "leaf.txt"
    cert_path.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    server = tls.local_context(Listen(cert=str(cert_path), key=str(key_path)), home)
    client = ssl.create_default_context(cafile=str(info.cert))
    with pytest.raises(ssl.SSLCertVerificationError, match="permitted subtree"):
        handshake(client, server, "example.com")


def handshake(client: ssl.SSLContext, server: ssl.SSLContext, name: str) -> None:
    c_in, c_out, s_in, s_out = (ssl.MemoryBIO() for _ in range(4))
    pairs = [
        (client.wrap_bio(c_in, c_out, server_hostname=name), c_out, s_in),
        (server.wrap_bio(s_in, s_out, server_side=True), s_out, c_in),
    ]
    for _ in range(5):
        for side, out, peer in pairs:
            with contextlib.suppress(ssl.SSLWantReadError):
                side.do_handshake()
            peer.write(out.read())


def test_auto_pair_is_reused_and_renewed(home):
    tls.local_context(Listen(), home)
    cert = home.certs / "prehole.pem"
    first = cert.read_bytes()
    tls.local_context(Listen(), home)
    assert cert.read_bytes() == first
    tls.generate_cert(home, days=5)
    soon = cert.read_bytes()
    tls.local_context(Listen(), home)
    assert cert.read_bytes() != soon
    (home.certs / "prehole.key").write_text("broken")
    tls.local_context(Listen(), home)


def test_external_adds_the_machine_name(home, monkeypatch):
    monkeypatch.setattr(socket, "gethostname", lambda: "my-box")
    tls.local_context(Listen(), home)
    tls.local_context(Listen(external=True), home)
    assert "my-box" in tls.list_certs(home)[0].hosts


def test_friendly_errors(home):
    one, two = tls.generate_cert(home, "one"), tls.generate_cert(home, "two")
    cases = [
        (Listen(cert="nope"), "no certificate named"),
        (Listen(cert=str(home.root / "gone.pem")), "does not exist"),
        (Listen(cert=str(one.cert), key=str(home.root / "gone.key")), "does not exist"),
        (Listen(cert=str(one.cert), key=str(two.key)), "not the private key"),
        (Listen(cert=str(one.cert)), "no private key"),
    ]
    tls.generate_cert(home, "old", days=0)
    cases.append((Listen(cert="old"), "expired"))
    encrypted = home.certs / "secret.txt"
    encrypted.write_bytes(
        ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(b"pw"),
        )
    )
    cases.append((Listen(cert=str(one.cert), key=str(encrypted)), "encrypted"))
    for listen, message in cases:
        with pytest.raises(tls.TlsError, match=message):
            tls.local_context(listen, home)
    for ca_file in (home.root / "gone.pem", one.key):
        with pytest.raises(tls.TlsError, match="ca_file"):
            tls.client_context(Backend(ca_file=str(ca_file)))
    assert tls.client_context(Backend()).minimum_version == ssl.TLSVersion.TLSv1_2
