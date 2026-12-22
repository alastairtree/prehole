from __future__ import annotations

import ssl

import pytest
from aiohttp import web
from fake_idp import FakeIdP

from prehole.auth.discovery import AuthError, _guess_issuers, _provider_name, endpoints, probe
from prehole.profile import Backend, OAuth
from prehole.tls import client_context


@pytest.fixture
async def idp():
    async with FakeIdP() as server:
        yield server


@pytest.fixture
async def serve():
    """Start a tiny backend from a handler; returns its URL."""
    runners: list[web.AppRunner] = []

    async def start(handler, context: ssl.SSLContext | None = None) -> str:
        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", handler)
        runner = web.AppRunner(app, access_log=None)
        await runner.setup()
        runners.append(runner)
        await web.TCPSite(runner, "127.0.0.1", 0, ssl_context=context).start()
        scheme = "https" if context else "http"
        return f"{scheme}://127.0.0.1:{runner.addresses[0][1]}"

    yield start
    for runner in runners:
        await runner.cleanup()


async def test_discovers_endpoints(idp):
    found = await endpoints(OAuth(issuer=idp.issuer + "/"), Backend())
    assert found.token_url == idp.token_url
    assert found.authorize_url == idp.authorize_url
    assert found.end_session_url.endswith("/logout")


async def test_explicit_urls_win(idp):
    oauth = OAuth(issuer=idp.issuer, token_url="http://127.0.0.1:1/token")
    assert (await endpoints(oauth, Backend())).token_url == "http://127.0.0.1:1/token"
    alone = OAuth(authorize_url="http://127.0.0.1:1/auth", token_url="http://127.0.0.1:1/token")
    assert (await endpoints(alone, Backend())).authorize_url == "http://127.0.0.1:1/auth"


async def test_oauth_authorization_server_document(serve):
    async def handler(request: web.Request) -> web.Response:
        if request.path != "/.well-known/oauth-authorization-server/tenant":
            raise web.HTTPNotFound
        base = f"http://{request.host}"
        return web.json_response(
            {
                "issuer": f"{base}/tenant",
                "authorization_endpoint": f"{base}/a",
                "token_endpoint": f"{base}/t",
            }
        )

    url = await serve(handler)
    found = await endpoints(OAuth(issuer=f"{url}/tenant"), Backend())
    assert found.token_url == f"{url}/t"


@pytest.mark.parametrize(
    ("metadata", "match"),
    [
        ({"issuer": "http://127.0.0.1:1/other"}, "another issuer"),
        ({"token_endpoint": "ftp://example.com/t"}, "not https"),
    ],
)
async def test_bad_documents(idp, metadata, match):
    idp.metadata = metadata
    with pytest.raises(AuthError, match=match):
        await endpoints(OAuth(issuer=idp.issuer), Backend())


async def test_unreachable_issuer():
    with pytest.raises(AuthError, match="cannot reach"):
        await endpoints(OAuth(issuer="http://127.0.0.1:1"), Backend())


@pytest.mark.parametrize(
    ("url", "issuer", "name"),
    [
        (
            "https://id.example/auth/realms/x/protocol/openid-connect/auth",
            "https://id.example/auth/realms/x",
            "Keycloak",
        ),
        (
            "https://login.microsoftonline.com/tid/oauth2/v2.0/authorize",
            "https://login.microsoftonline.com/tid/v2.0",
            "Microsoft Entra ID",
        ),
        (
            "https://a.okta.com/oauth2/default/v1/authorize",
            "https://a.okta.com/oauth2/default",
            "Okta",
        ),
        ("https://a.eu.auth0.com/authorize", "https://a.eu.auth0.com", "Auth0"),
    ],
)
def test_issuer_guesses(url, issuer, name):
    assert _guess_issuers(url)[0] == issuer
    assert _provider_name(url) == name


@pytest.mark.parametrize(
    ("status", "headers", "auth"),
    [
        (200, {}, "none"),
        (401, {"WWW-Authenticate": 'Basic realm="x"'}, "basic"),
        (401, {"WWW-Authenticate": "Bearer"}, "bearer"),
        (401, {}, "unknown"),
        (404, {}, "unknown"),
    ],
)
async def test_probe_answers(serve, status, headers, auth):
    async def handler(request: web.Request) -> web.Response:
        return web.Response(status=status, headers=headers)

    result = await probe(await serve(handler), Backend())
    assert (result.reachable, result.status, result.auth) == (True, status, auth)
    assert result.summary


async def test_probe_follows_redirects_to_the_provider(serve, idp):
    async def handler(request: web.Request) -> web.Response:
        if "text/html" not in request.headers["Accept"]:
            return web.json_response({}, status=401)
        if request.path == "/api":
            raise web.HTTPFound("/oauth2/start")
        raise web.HTTPFound(f"{idp.authorize_url}?client_id=gateway&response_type=code")

    result = await probe(await serve(handler) + "/api", Backend())
    assert (result.auth, result.issuer, result.provider) == ("oidc", idp.issuer, "Keycloak")
    assert not idp.authorize_requests  # it stopped short of the provider


async def test_probe_reads_resource_metadata(serve, idp):
    async def handler(request: web.Request) -> web.Response:
        if request.path == "/meta":
            return web.json_response({"authorization_servers": [idp.issuer]})
        challenge = f'Bearer resource_metadata="http://{request.host}/meta"'
        return web.Response(status=401, headers={"WWW-Authenticate": challenge})

    result = await probe(await serve(handler), Backend())
    assert (result.auth, result.issuer) == ("oidc", idp.issuer)


async def test_probe_untrusted_certificate(serve, tmp_path):
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    cert_file, key_file = tmp_path / "c.pem", tmp_path / "k.pem"
    cert_file.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_file, key_file)

    async def handler(request: web.Request) -> web.Response:
        return web.Response()

    url = await serve(handler, context)
    assert client_context(Backend())
    result = await probe(url, Backend())
    assert (result.reachable, result.tls_error, result.auth) == (True, True, "none")
    assert "certificate" in result.detail


@pytest.mark.parametrize("url", ["http://127.0.0.1:1", "not a url", "http://[", ""])
async def test_probe_never_raises(url):
    result = await probe(url, Backend())
    assert not result.reachable and result.summary


@pytest.mark.parametrize(
    "metadata",
    [
        {"token_endpoint_auth_methods_supported": 5},
        {"token_endpoint": "https://[::1"},
        {"authorization_endpoint": "https://x.example/\x1b]0;pwned\x07"},
    ],
)
async def test_hostile_metadata_is_an_auth_error(idp, metadata):
    idp.metadata = metadata
    with pytest.raises(AuthError) as error:
        await endpoints(OAuth(issuer=idp.issuer), Backend())
    assert str(error.value).isprintable()


async def test_deeply_nested_metadata(serve):
    async def handler(request: web.Request) -> web.Response:
        return web.Response(text="[" * 200000, content_type="application/json")

    with pytest.raises(AuthError):
        await endpoints(OAuth(issuer=await serve(handler)), Backend())


async def test_control_characters_in_explicit_urls():
    oauth = OAuth(authorize_url="http://127.0.0.1/a\x1b[2J", token_url="http://127.0.0.1/t")
    with pytest.raises(AuthError, match="control characters"):
        await endpoints(oauth, Backend())
