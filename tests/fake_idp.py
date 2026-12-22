"""A small, strict OpenID Connect provider on a real loopback socket, for tests."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import secrets
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote_plus, urlencode, urlsplit

from aiohttp import web


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jwt(payload: dict[str, Any]) -> str:
    return f"{b64(b'{}')}.{b64(json.dumps(payload).encode())}.{b64(secrets.token_bytes(8))}"


@dataclass
class FakeIdP:
    public_client: str = "prehole"
    confidential_client: str = "service"
    client_secret: str = "s3cret:+ /&"
    path: str = "/realms/test"
    access_lifetime: float | None = 300
    refresh_lifetime: float | None = 1800
    send_expires_in: bool = True
    send_id_token: bool = True
    rotate: bool = True
    send_refresh_on_refresh: bool = True
    send_iss: bool = True
    nonce_override: str = ""
    authorize_error: str = ""
    auth_methods: list[str] = field(default_factory=lambda: ["client_secret_basic"])
    metadata: dict[str, Any] = field(default_factory=dict)  # overrides discovery fields
    #: (status, body) answers the token endpoint gives before behaving again
    token_failures: list[tuple[int, Any]] = field(default_factory=list)
    token_delay: asyncio.Event | None = None

    def __post_init__(self) -> None:
        self.origin = ""
        self.codes: dict[str, dict[str, str]] = {}
        self.refresh_tokens: dict[str, dict[str, Any]] = {}  # live and used ones
        self.access_tokens: set[str] = set()
        self.token_requests: list[dict[str, str]] = []
        self.authorize_requests: list[dict[str, str]] = []
        self.revoked: list[str] = []
        self.logouts: list[str] = []
        self.reuse_detected = 0
        self._runner: web.AppRunner | None = None

    @property
    def issuer(self) -> str:
        return self.origin + self.path

    @property
    def authorize_url(self) -> str:
        return f"{self.issuer}/protocol/openid-connect/auth"

    @property
    def token_url(self) -> str:
        return f"{self.issuer}/protocol/openid-connect/token"

    async def __aenter__(self) -> FakeIdP:
        app = web.Application()
        base = f"{self.path}/protocol/openid-connect"
        app.router.add_get(f"{self.path}/.well-known/openid-configuration", self._discovery)
        app.router.add_get(f"{base}/auth", self._authorize)
        app.router.add_post(f"{base}/token", self._token)
        app.router.add_post(f"{base}/revoke", self._revoke)
        app.router.add_post(f"{base}/logout", self._logout)
        self._runner = web.AppRunner(app, access_log=None)
        await self._runner.setup()
        site = web.TCPSite(self._runner, "127.0.0.1", 0)
        await site.start()
        self.origin = f"http://127.0.0.1:{self._runner.addresses[0][1]}"
        return self

    async def __aexit__(self, *exc: object) -> None:
        assert self._runner
        await self._runner.cleanup()

    def forget_sessions(self) -> None:
        """What an administrator ending the session does."""
        self.refresh_tokens.clear()

    async def _discovery(self, request: web.Request) -> web.Response:
        base = f"{self.issuer}/protocol/openid-connect"
        return web.json_response(
            {
                "issuer": self.issuer,
                "authorization_endpoint": self.authorize_url,
                "token_endpoint": self.token_url,
                "revocation_endpoint": f"{base}/revoke",
                "end_session_endpoint": f"{base}/logout",
                "token_endpoint_auth_methods_supported": self.auth_methods,
                "authorization_response_iss_parameter_supported": self.send_iss,
                **self.metadata,
            }
        )

    async def _authorize(self, request: web.Request) -> web.Response:
        query = dict(request.query)
        self.authorize_requests.append(query)
        uri = query.get("redirect_uri", "")
        parts = urlsplit(uri)
        if query.get("client_id") != self.public_client and (
            query.get("client_id") != self.confidential_client
        ):
            return web.Response(status=400, text="unknown client")
        if parts.hostname not in ("127.0.0.1", "localhost") or parts.path != "/callback":
            return web.Response(status=400, text="invalid redirect_uri")
        if (
            query.get("response_type") != "code"
            or query.get("code_challenge_method") != "S256"
            or not query.get("code_challenge")
            or not query.get("state")
        ):
            return web.Response(status=400, text="invalid request")
        answer = {"state": query["state"]}
        if self.send_iss:
            answer["iss"] = self.issuer
        if self.authorize_error:
            answer |= {"error": self.authorize_error, "error_description": "<b>no</b>"}
        else:
            code = secrets.token_urlsafe(16)
            self.codes[code] = query
            answer["code"] = code
        raise web.HTTPFound(f"{uri}?{urlencode(answer)}")

    def _client(self, request: web.Request, form: dict[str, str]) -> str | None:
        header = request.headers.get("Authorization", "")
        if header.startswith("Basic "):
            user, _, password = base64.b64decode(header[6:]).decode().partition(":")
            user, password = unquote_plus(user), unquote_plus(password)
        else:
            user, password = form.get("client_id", ""), form.get("client_secret", "")
        if user == self.public_client and not password:
            return user
        if user == self.confidential_client and password == self.client_secret:
            return user
        return None

    def _refuse(self, error: str, description: str = "", status: int = 400) -> web.Response:
        return web.json_response({"error": error, "error_description": description}, status=status)

    async def _token(self, request: web.Request) -> web.Response:
        form = {k: str(v) for k, v in (await request.post()).items()}
        self.token_requests.append(
            form | {"authorization": request.headers.get("Authorization", "")}
        )
        if self.token_delay:
            await self.token_delay.wait()
        if self.token_failures:
            status, body = self.token_failures.pop(0)
            if isinstance(body, str):
                return web.Response(status=status, text=body)
            return web.json_response(body, status=status)
        client = self._client(request, form)
        if client is None:
            return self._refuse("invalid_client", "Invalid client credentials", 401)
        grant = form.get("grant_type")
        if grant == "authorization_code":
            asked = self.codes.pop(form.get("code", ""), None)
            if asked is None or asked["client_id"] != client:
                return self._refuse("invalid_grant", "Code not valid")
            if form.get("redirect_uri") != asked["redirect_uri"]:
                return self._refuse("invalid_grant", "Incorrect redirect_uri")
            digest = hashlib.sha256(form.get("code_verifier", "").encode()).digest()
            if b64(digest) != asked["code_challenge"]:
                return self._refuse("invalid_grant", "PKCE verification failed")
            return self._grant(client, secrets.token_urlsafe(8), asked.get("nonce", ""))
        if grant == "refresh_token":
            held = self.refresh_tokens.get(form.get("refresh_token", ""))
            if held is None or held["client"] != client:
                return self._refuse("invalid_grant", "Session not active")
            if held["used"]:
                self.reuse_detected += 1
                family = held["family"]
                self.refresh_tokens = {
                    k: v for k, v in self.refresh_tokens.items() if v["family"] != family
                }
                return self._refuse("invalid_grant", "Maximum allowed refresh token reuse")
            held["used"] = self.rotate
            return self._grant(client, held["family"], "", refreshing=True)
        if grant == "client_credentials":
            if client != self.confidential_client:
                return self._refuse("unauthorized_client", "Public client", 401)
            return self._grant(client, "", "", refresh=False)
        return self._refuse("unsupported_grant_type")

    def _grant(
        self,
        client: str,
        family: str,
        nonce: str,
        *,
        refresh: bool = True,
        refreshing: bool = False,
    ) -> web.Response:
        claims: dict[str, Any] = {
            "sub": "1234",
            "preferred_username": "alice",
            "jti": secrets.token_hex(4),
        }
        if self.access_lifetime is not None:
            claims["exp"] = time.time() + self.access_lifetime
        access = jwt(claims)
        self.access_tokens.add(access)
        body: dict[str, Any] = {"access_token": access, "token_type": "Bearer"}
        if self.send_expires_in and self.access_lifetime is not None:
            body["expires_in"] = self.access_lifetime
        if self.send_id_token and refresh:
            nonce = self.nonce_override or nonce
            body["id_token"] = jwt({**claims, "aud": client, "nonce": nonce})
        replace = self.rotate and self.send_refresh_on_refresh
        if refresh and (not refreshing or replace):
            token = secrets.token_urlsafe(24)
            self.refresh_tokens[token] = {"client": client, "family": family, "used": False}
            body["refresh_token"] = token
            if self.refresh_lifetime is not None:
                body["refresh_expires_in"] = self.refresh_lifetime
        return web.json_response(body)

    async def _revoke(self, request: web.Request) -> web.Response:
        form = await request.post()
        self.revoked.append(str(form["token"]))
        self.refresh_tokens.pop(str(form["token"]), None)
        return web.Response()

    async def _logout(self, request: web.Request) -> web.Response:
        form = await request.post()
        self.logouts.append(str(form["refresh_token"]))
        return web.Response(status=204)
