"""One profile's listener: who may connect, what may pass, and its life from start to stop."""

from __future__ import annotations

import asyncio
import errno
import logging
import re
import time
from collections import deque
from dataclasses import dataclass
from enum import StrEnum

import aiohttp
from aiohttp import web

from ..auth.base import Authenticator, NoAuth
from ..net import new_session
from ..paths import Home
from ..profile import Profile
from ..recipes import client_templates
from ..secrets import Secrets
from ..store import Store
from ..tls import TlsError, local_context
from ..tunnel import Lease, TunnelPool, TunnelState, TunnelStatus
from ..via import parse_via
from . import replies
from .body import RequestBody, expects_continue
from .budget import BUDGET, MOST, Budget
from .events import Body, Bus, Event, EventKind, Exchange, Verdict
from .exchange import Config, Retention, Tracked
from .forward import Forwarder
from .graphql import json_only, only_reads
from .headers import capture, mask_target, worth_masking
from .listen import open_sockets, other_owner, remove_run_file, write_run_file
from .localauth import (
    CHALLENGE,
    check_headers,
    cross_site,
    cross_site_basic,
    has_credential,
    loopback_host_ok,
    names_this_proxy,
)
from .policy import BadPath, PolicyEngine
from .stats import Stats
from .websocket import WebsocketRelay, is_websocket, refuse_redirects
from .wire import clean

_STOP_GRACE = 1.0
_HISTORY = 1000
_MAX_LINE = 64 * 1024
_ABSOLUTE_FORM = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/?#]*")

# aiohttp's messages about bad requests can quote headers, and would garble a terminal UI
_quiet = logging.getLogger("prehole.aiohttp")
_quiet.addHandler(logging.NullHandler())
_quiet.propagate = False


def _path_of(target: str) -> str:
    """Path and query of a request target, which may be a whole URL."""
    if absolute := _ABSOLUTE_FORM.match(target):
        target = target[absolute.end() :]
        return target if target.startswith("/") else "/" + target
    return target


class ProxyState(StrEnum):
    STOPPED = "stopped"
    RUNNING = "running"
    ERROR = "error"


@dataclass(frozen=True)
class ClientVars:
    """The variables that point tools at a proxy, kept apart by where they come from."""

    tool: dict[str, str]  # the recipe's, with the profile's own over them
    general: dict[str, str]  # PREHOLE_*, the same for every proxy
    exec_only: dict[str, str]  # for `prehole exec` alone

    @property
    def shell(self) -> dict[str, str]:
        """What is set in a person's own shell."""
        return {**self.tool, **self.general}


def _unsent(transport: asyncio.WriteTransport) -> int:
    """How many bytes the client has not taken yet."""
    try:
        return transport.get_write_buffer_size()
    except AttributeError:  # what asyncio raises for a TLS connection that is already closed
        return 0


def _record(tracked: Tracked, response: web.Response) -> None:
    """Note in the exchange a response prehole made itself."""
    if isinstance(response.body, bytes):
        tracked.response.feed(response.body)
    tracked.responded(response.status, response.reason or "", response.headers)


class ProxyServer:
    """Serves one profile on a local port and forwards to its backend."""

    def __init__(
        self,
        slug: str,
        profile: Profile,
        secrets: Secrets,
        home: Home,
        bus: Bus,
        authenticator: Authenticator | None = None,
        *,
        advertise: bool = True,
        tunnels: TunnelPool | None = None,
        budget: Budget = BUDGET,
    ) -> None:
        self.slug = slug
        self._advertise = advertise  # in a run file, for other preholes to find
        self.profile = profile
        self.secrets = secrets
        self.home = home
        self.bus = bus
        self.authenticator: Authenticator = authenticator or NoAuth()
        self.state = ProxyState.STOPPED
        self.error = ""
        self.stats = Stats()
        self.history: deque[Exchange] = deque(maxlen=_HISTORY)
        self.active: dict[int, Exchange] = {}
        self.retention = Retention(count=_HISTORY)
        self.budget = budget
        self._websockets: set[WebsocketRelay] = set()
        self.started_at: float | None = None
        self._config: Config | None = None
        self._port = profile.listen.port
        self._web: web.Server | None = None
        self._listeners: list[asyncio.Server] = []
        self._session: aiohttp.ClientSession | None = None
        self._tasks: set[asyncio.Task] = set()
        self._stopping = False
        self.tunnels = tunnels or TunnelPool()
        self._lease: Lease | None = None
        self._tunnel_said = ""

    @property
    def port(self) -> int:
        return self._port

    @property
    def scheme(self) -> str:
        return "https" if self.profile.listen.https else "http"

    @property
    def url(self) -> str:
        return f"{self.scheme}://127.0.0.1:{self.port}"

    def client_vars(self, host: str = "127.0.0.1") -> ClientVars:
        """The variables for a tool that reaches this proxy at `host`."""
        secrets = self.secrets
        url = f"{self.scheme}://{f'[{host}]' if ':' in host else host}:{self.port}"
        values = {
            "url": url,
            "host": host,
            "port": str(self.port),
            "user": secrets.local_user,
            "password": secrets.local_password,
            "key": secrets.local_key,
        }
        placeholder = re.compile(r"\{(" + "|".join(values) + r")\}")

        def filled(templates: dict[str, str]) -> dict[str, str]:
            return {
                name: placeholder.sub(lambda match: values[match[1]], value)
                for name, value in templates.items()
            }

        env, exec_env = client_templates(self.profile)
        general = {"PREHOLE_URL": url}
        mode = self.profile.local_auth.mode
        if mode == "basic":
            general["PREHOLE_USER"] = secrets.local_user
            general["PREHOLE_PASSWORD"] = secrets.local_password
        elif mode == "header":
            general["PREHOLE_KEY"] = secrets.local_key
        tool = {name: value for name, value in filled(env).items() if name not in general}
        return ClientVars(tool, general, filled(exec_env))

    def client_env(self) -> dict[str, str]:
        """The variables that point a tool at this proxy."""
        return self.client_vars().shell

    @property
    def tunnel(self) -> Lease | None:
        """This proxy's hold on its tunnel, while it runs and has one."""
        return self._lease

    def tunnel_status(self) -> TunnelStatus | None:
        """Where the tunnel stands; None without one."""
        if not self.profile.tunnel.via:
            return None
        if self._lease is None:
            via = self.profile.tunnel.via
            return TunnelStatus(TunnelState.CLOSED, via, parse_via(via).host)
        return self._lease.status

    def _tunnel_changed(self, status: TunnelStatus) -> None:
        if status.state is TunnelState.CLOSED:
            return
        said = f"tunnel to {status.host}: {status.state.value.replace('_', ' ')}"
        if status.detail:
            said += f", {status.detail}"
        if said != self._tunnel_said:
            self._tunnel_said = said
            self._announce(said)

    def _tunnel_secrets(self) -> dict[str, str]:
        return self.secrets.values

    def _keep_secret(self, name: str, value: str) -> None:
        def change(secrets: Secrets) -> None:
            secrets.values[name] = value

        Store(self.home).update_secrets(self.slug, change)

    def _announce(self, message: str) -> None:
        self.bus.publish(Event(EventKind.PROXY, self.slug, message=message))

    def _publish(self, event: Event) -> None:
        self.stats.observe(event)
        self.bus.publish(event)

    async def start(self) -> None:
        """Listen. A failure leaves the proxy in ERROR with `error` set."""
        if self.state is ProxyState.RUNNING:
            return
        self.error = ""
        self._stopping = False
        try:
            await self._open()
        except (OSError, TlsError, ValueError) as error:
            await self._release()
            self.state = ProxyState.ERROR
            self.error = self._explain(error)
            self._announce(f"failed to start: {self.error}")
            return
        except BaseException:
            await self._release()
            raise
        self.state = ProxyState.RUNNING
        self.started_at = time.time()
        if self._lease is not None:
            self._lease.start()  # in the background: the local port is open already
        await self.authenticator.start()
        self._announce(f"listening at {self.url}")

    async def _open(self) -> None:
        self._config = Config(self.profile, self.secrets, PolicyEngine(self.profile.policy))
        listen = self.profile.listen
        self._port = listen.port
        context = local_context(listen, self.home) if listen.https else None
        if self.profile.tunnel.via:
            self._tunnel_said = ""
            self._lease = self.tunnels.lease(
                self.profile.tunnel,
                self.home,
                slug=self.slug,
                connect_timeout=self.profile.backend.connect_timeout,
                secrets=self._tunnel_secrets,
                save=self._keep_secret,
                listener=self._tunnel_changed,
            )
        # only the sign-in settings say whether tokens are fetched through it
        if hasattr(self.authenticator, "route"):
            signs_far = self.profile.tunnel.sign_in
            self.authenticator.route = self._lease if signs_far else None  # ty: ignore[invalid-assignment]
        self._session = new_session(self.profile.backend, self._lease)
        self._session.trace_configs.append(refuse_redirects())
        self._web = replies.Server(
            self._handle,
            handler_cancellation=True,  # a client that goes away ends its backend request
            access_log=None,
            logger=_quiet,
            auto_decompress=False,
            max_line_size=_MAX_LINE,
            max_field_size=_MAX_LINE,
            max_headers=512,
            lingering_time=2.0,  # how long an unread upload is swallowed after the answer
        )
        loop = asyncio.get_running_loop()
        sockets = open_sockets(listen.bind_host, listen.port)
        self._port = sockets[0].getsockname()[1]
        try:
            for sock in sockets:
                self._listeners.append(await loop.create_server(self._web, sock=sock, ssl=context))
        except BaseException:
            for sock in sockets:
                sock.close()
            raise
        if self._advertise:
            write_run_file(self.home, self.slug, self.url)

    def _explain(self, error: Exception) -> str:
        if isinstance(error, OSError) and error.errno == errno.EADDRINUSE:
            if pid := other_owner(self.home, self.slug, self.port):
                return f"already running in another prehole (pid {pid})"
            return f"port {self.port} is already in use"
        if isinstance(error, OSError):
            return error.strerror or type(error).__name__
        return str(error)

    async def stop(self) -> None:
        """Stop accepting at once; running exchanges get a second, then are cut."""
        if self._web is None:
            self.state = ProxyState.STOPPED
            self.error = ""
            return
        self._stopping = True
        for listener in self._listeners:
            listener.close()
        self._web.pre_shutdown()
        if self._tasks:
            _, running = await asyncio.wait(set(self._tasks), timeout=_STOP_GRACE)
            for task in running:
                task.cancel()
            if running:
                await asyncio.wait(running, timeout=_STOP_GRACE * 3)
        for connection in self._web.connections:
            transport = connection.transport
            stuck = transport is not None and _unsent(transport)
            connection.force_close()
            if transport is not None and stuck:
                transport.abort()
        await self.authenticator.close()
        await self._release()
        if self._advertise:
            remove_run_file(self.home, self.slug)
        self.state = ProxyState.STOPPED
        self.error = ""
        self.started_at = None
        self._announce("stopped")

    async def _release(self) -> None:
        for listener in self._listeners:
            listener.close()
        self._listeners = []
        self._web = None
        if self._session is not None:
            await self._session.close()
            self._session = None
        if self._lease is not None:
            await self._lease.release()
            self._lease = None

    def reconfigure(self, profile: Profile, secrets: Secrets) -> bool:
        """Apply what can be applied live. True: nothing was, as it takes a restart."""
        old = self.profile
        # an authenticator reads oauth and backend once: a new one is made by restarting
        connect = ("verify_tls", "ca_file", "connect_timeout")
        if (
            profile.listen != old.listen
            or profile.url != old.url
            or profile.tunnel != old.tunnel
            or profile.oauth != old.oauth
            or (profile.oauth is not None and profile.backend != old.backend)
            or any(getattr(profile.backend, n) != getattr(old.backend, n) for n in connect)
        ):
            return True
        if secrets != self.secrets and (reload := getattr(self.authenticator, "reload", None)):
            reload(secrets)
        retry = self._lease is not None and any(
            secrets.values.get(name) != self.secrets.values.get(name)
            for name in ("ssh_password", "ssh_passphrase")
        )
        self.profile, self.secrets = profile, secrets
        if retry and self._lease is not None:
            self._lease.wake()
        if self._config is not None:
            # the profile's rules were checked when it was validated
            self._config = Config(profile, secrets, PolicyEngine(profile.policy))
            self._announce("reconfigured")
            for relay in list(self._websockets):
                if not relay.allowed(self._config):
                    relay.revoked.set()
        return False

    def revoke_websockets(self) -> None:
        """Close every open websocket with 1008, as when the profile is disabled."""
        for relay in list(self._websockets):
            relay.revoked.set()

    def _current(self) -> Config:
        assert self._config is not None  # noqa: S101
        return self._config

    async def _handle(self, request: web.BaseRequest) -> web.StreamResponse:
        task = asyncio.current_task()
        assert task is not None  # noqa: S101
        self._tasks.add(task)
        try:
            return await self._tracked(request)
        finally:
            self._tasks.discard(task)

    async def _tracked(self, request: web.BaseRequest) -> web.StreamResponse:
        config = self._config
        assert config is not None  # noqa: S101
        secrets = worth_masking(config.known_secrets() + self.authenticator.credentials())
        logging_ = config.profile.logging
        logged = int(logging_.max_mb * 1024 * 1024 / 4) if logging_.bodies else 0
        websocket = is_websocket(request)
        exchange = Exchange(
            profile=self.slug,
            method="WS" if websocket else request.method,
            # a tool that uses prehole as its HTTP proxy sends the whole URL: the log wants the path
            target=clean(mask_target(_path_of(request.raw_path), secrets)),
            client=request.remote or "",
            http_version=f"{request.version.major}.{request.version.minor}",
            request_headers=capture(request.headers, secrets, config.secret_headers()),
            request_body=self._body(logged),
            response_body=self._body(logged),
        )
        tracked = Tracked(exchange, self._publish, secrets, config.secret_headers())
        if tracked.request.decode(", ".join(request.headers.getall("Content-Encoding", []))):
            exchange.request_headers = [
                (name, value)
                for name, value in exchange.request_headers
                if name.lower() != "content-encoding"
            ]
        self.active[exchange.id] = exchange
        self.history.append(exchange)
        tracked.emit(EventKind.STARTED)
        try:
            response = await self._route(config, request, tracked, websocket)
            if isinstance(response, replies.OwnResponse) and exchange.status is None:
                _record(tracked, response)
            return response
        except asyncio.CancelledError:
            tracked.note("proxy stopped" if self._stopping else "client disconnected")
            raise
        except ConnectionError:
            tracked.note("client disconnected")
            raise
        except Exception as error:
            # only the type: the message could quote a header
            tracked.note(f"internal error: {type(error).__name__}", Verdict.ERROR)
            if exchange.status is not None:
                request.protocol.force_close()
                raise ConnectionResetError from None
            response = replies.error(500, "internal", exchange.note)
            _record(tracked, response)
            return response
        finally:
            self.active.pop(exchange.id, None)
            tracked.finish()
            self.retention.keep(exchange)  # after the logs have had the whole bodies

    def _body(self, logged: int) -> Body:
        return Body(max(MOST, logged), logged=logged, budget=self.budget)

    async def _route(
        self, config: Config, request: web.BaseRequest, tracked: Tracked, websocket: bool
    ) -> web.StreamResponse:
        profile, auth = config.profile, config.profile.local_auth

        def refuse(
            status: int,
            code: str,
            message: str,
            verdict: Verdict = Verdict.DENIED,
            **extra: str,
        ) -> web.Response:
            response = replies.error(status, code, message, **extra)
            if code == "unauthorized" and auth.mode == "basic":
                response.headers["WWW-Authenticate"] = CHALLENGE
            if expects_continue(request):
                response.force_close()
            tracked.note(message, verdict)
            return response

        if len(request.headers.getall("Host", [])) > 1:
            return refuse(400, "bad_request", "More than one Host header")
        codings = ",".join(request.headers.getall("Transfer-Encoding", [])).strip().lower()
        if codings not in ("", "chunked"):
            response = refuse(400, "bad_request", "Unsupported Transfer-Encoding")
            response.force_close()
            return response
        containers = auth.mode != "none"
        if not profile.listen.external and not loopback_host_ok(
            request.headers, containers=containers
        ):
            return refuse(421, "misdirected", "The Host header does not name this machine")
        # A tool with prehole as its HTTP proxy asks it for everything. What is meant for another
        # server must not reach the backend, which would get that server's data and our credentials.
        if (absolute := _ABSOLUTE_FORM.match(request.raw_path)) and not names_this_proxy(
            absolute[0], self.port, containers=containers, external=profile.listen.external
        ):
            why = "This is prehole, which only passes on requests for its own backend"
            return refuse(421, "misdirected", why)
        foreign = {"none": cross_site, "basic": cross_site_basic}.get(auth.mode)
        if foreign and foreign(request.headers, self.scheme, self.port):
            return refuse(403, "cross_site", "A page from another site may not use this proxy")

        message_auth = (
            websocket
            and auth.websocket_message
            and auth.mode != "none"
            and not has_credential(request.headers, auth)
        )
        if not message_auth:
            if not check_headers(request.headers, auth, config.secrets):
                return refuse(
                    401, "unauthorized", "Missing or wrong local credentials", Verdict.UNAUTHORIZED
                )
            if auth.mode == "basic":
                tracked.ex.user = config.secrets.local_user

        target = _path_of(request.raw_path)
        if request.method == "CONNECT":
            return refuse(403, "denied_by_prehole", "CONNECT is not allowed through prehole")
        try:
            target.encode("utf-8")
            decision = config.policy.decide(
                tracked.ex.method, target.partition("?")[0], request.headers
            )
        except UnicodeEncodeError:
            return refuse(400, "bad_path", "the path is not valid UTF-8")
        except BadPath as error:
            return refuse(400, "bad_path", str(error))
        body = None
        if decision.graphql:
            body = RequestBody(request, tracked.request) if request.body_exists else None
            # a server may take the query from the URL instead of the body that is checked
            plain = body is not None and "?" not in target and json_only(request.headers)
            try:
                reads = plain and await body.complete() and only_reads(body.kept)
            except Exception:
                if body is None or not body.error:
                    raise
                return refuse(400, "bad_request", "The request body could not be read")
            if not reads:
                why = "read-only mode allows GraphQL queries here, and this is not one"
                return refuse(403, "denied_by_prehole", why, rule=decision.rule)
        elif not decision.allowed:
            return refuse(403, "denied_by_prehole", decision.reason, rule=decision.rule)

        assert self._session is not None  # noqa: S101
        arguments = (
            self.slug,
            config,
            self.authenticator,
            self._session,
            request,
            tracked,
            target,
            self.scheme,
        )
        if websocket:
            relay = WebsocketRelay(
                *arguments,
                message_auth=message_auth,
                current=self._current,
                open_sockets=self._websockets,
                tunnel=self._lease,
            )
            return await relay.run()
        return await Forwarder(*arguments, body=body, tunnel=self._lease).run()
