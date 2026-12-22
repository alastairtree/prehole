"""Shoot the documentation's screenshots, and the demo, from the real app.

    uv run python scripts/shoot.py shots docs/assets/shots
    uv run python scripts/shoot.py demo docs/assets/demo.webp

Runs the terminal UI on a throwaway home against a small local backend, with traffic, and saves
what it draws. Needs node with Playwright's Chromium (see svg2png.js), and ffmpeg for the demo.
"""

from __future__ import annotations

import asyncio
import os
import random
import subprocess
import sys
import tempfile
import time
from pathlib import Path

os.environ["PREHOLE_HOME"] = tempfile.mkdtemp(prefix="prehole-shoot-")
os.environ["NO_PROXY"] = "*"
os.environ.setdefault("TEXTUAL_COLOR_SYSTEM", "truecolor")  # whatever this terminal has

import aiohttp
from aiohttp import web

from prehole.engine.events import Event
from prehole.engine.server import ProxyServer
from prehole.profile import OAuth, Profile
from prehole.recipes import RECIPES
from prehole.secrets import Secrets, Token
from prehole.store import Store
from prehole.tui.app import PreholeApp
from prehole.tui.card import ProxyCard

HERE = Path(__file__).parent
FPS = 10
SHOWN = {
    "prefect": "https://platform.example.org/pipelines",
    "github": "https://api.github.com",
    "reports": "https://reports.example.com/v2",
    "billing": "https://billing.example.com",
}
RUN = {
    "id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
    "name": "nightly-refresh",
    "state": {"type": "FAILED", "message": "Flow run encountered an exception: KeyError('day')"},
    "tags": ["etl", "nightly"],
    "total_run_time": 41.5,
    "next": "/api/flow_runs?page=2",
}


async def backend(request: web.Request) -> web.StreamResponse:
    await request.read()
    await asyncio.sleep(random.uniform(0.02, 0.18))
    if "missing" in request.path:
        return web.json_response({"detail": "Not found"}, status=404)
    if "report" in request.path and random.random() < 0.15:
        return web.json_response({"error": "timeout"}, status=504)
    many = random.randint(1, 5)
    return web.json_response([RUN] * many if request.method == "POST" else RUN)


TRAFFIC = [
    ("prefect", "POST", "/api/flow_runs/filter", 6),
    ("prefect", "GET", "/api/flow_runs/3fa85f64-5717-4562-b3fc-2c963f66afa6", 4),
    ("prefect", "POST", "/api/logs/filter", 4),
    ("prefect", "GET", "/api/deployments/name/etl/nightly", 2),
    ("prefect", "GET", "/api/admin/version", 1),
    ("prefect", "DELETE", "/api/flow_runs/3fa85f64-5717-4562-b3fc-2c963f66afa6", 2),
    ("prefect", "POST", "/api/deployments/5a1b/create_flow_run", 1),
    ("github", "GET", "/repos/alastairtree/prehole/issues", 4),
    ("github", "GET", "/repos/alastairtree/prehole/pulls/7", 3),
    ("github", "POST", "/repos/alastairtree/prehole/issues/7/comments", 2),
    ("github", "PATCH", "/repos/alastairtree/prehole/issues/7", 1),
    ("github", "GET", "/users/missing", 1),
    ("reports", "GET", "/report/weekly", 3),
    ("reports", "PUT", "/report/weekly/notes", 1),
]


def make_store(port: int) -> Store:
    store = Store()
    local = f"http://127.0.0.1:{port}"
    secrets = Secrets.generate()
    prefect = RECIPES["prefect"].build(
        local, oauth=OAuth(issuer="https://platform.example.org/auth/realms/platform")
    )
    prefect.name = "Prefect"
    prefect.policy.read_only = True
    now = time.time()
    secrets.token = Token(
        # header.{"preferred_username": "ada"}.signature
        access_token="e30.eyJwcmVmZXJyZWRfdXNlcm5hbWUiOiAiYWRhIn0.c2ln",
        refresh_token="kept",
        obtained_at=now - 62,
        signed_in_at=now - 9000,
        expires_at=now + 238,
        refresh_expires_at=now + 500_000,
    )
    store.create(prefect, secrets, slug="prefect")
    github = RECIPES["github"].build(local)
    github.name = "GitHub"
    github.url = local
    github.policy.deny = ["DELETE /repos/**", "/repos/*/*/actions/secrets/**"]
    keys = Secrets.generate()
    keys.values = dict.fromkeys(("token", "api_key"), "kept-by-prehole")
    store.create(github, keys, slug="github")
    store.create(Profile(name="Reports", url=local), slug="reports")
    store.create(Profile(name="Billing", url=local, enabled=False), slug="billing")
    return store


async def send(app: PreholeApp, session: aiohttp.ClientSession, count: int, pace: float) -> None:
    calls = random.choices(TRAFFIC, weights=[c[3] for c in TRAFFIC], k=count)
    tasks = []
    for slug, method, path, _ in calls:
        proxy: ProxyServer = app.supervisor.proxies[slug]
        tasks.append(asyncio.create_task(call(proxy, session, method, path)))
        await asyncio.sleep(random.expovariate(1 / pace) if pace else 0)
    await asyncio.gather(*tasks)


async def call(proxy: ProxyServer, session, method: str, path: str) -> None:
    secrets = proxy.secrets
    mode = proxy.profile.local_auth.mode
    headers = {"User-Agent": "prefect/3.9.3 (API 0.8.4)", "Accept": "application/json"}
    if mode == "header":
        headers[proxy.profile.local_auth.header] = f"Bearer {secrets.local_key}"
    if mode == "basic":
        headers["Authorization"] = aiohttp.encode_basic_auth(
            secrets.local_user, secrets.local_password
        )
    body = {"limit": 20, "sort": "START_TIME_DESC"} if method == "POST" else None
    async with session.request(method, proxy.url + path, headers=headers, json=body) as r:
        await r.read()


class Camera:
    def __init__(self, app: PreholeApp, folder: Path, port: int) -> None:
        self.app, self.folder, self.port = app, folder, port
        self.pairs: list[tuple[Path, Path]] = []

    def shoot(self, out: Path) -> None:
        svg = self.app.export_screenshot(title="prehole")
        path = self.folder / f"{len(self.pairs):04}.svg"
        path.write_text(svg, encoding="utf-8")
        self.pairs.append((path, out))

    def develop(self, scale: float) -> None:
        listing = self.folder / "pairs.txt"
        listing.write_text("\n".join(f"{a}\t{b}" for a, b in self.pairs), encoding="utf-8")
        subprocess.run(["node", HERE / "svg2png.js", str(scale), listing], check=True)


def disguise(app: PreholeApp, port: int) -> None:
    """Show the addresses of the backends the demo is about, not of the local stand-in."""
    for slug, url in SHOWN.items():
        proxy = app.supervisor.proxies[slug]
        proxy.profile = proxy.profile.model_copy(update={"url": url})

    def rename(event: Event) -> None:
        if event.exchange:
            exchange = event.exchange
            exchange.backend_url = exchange.backend_url.replace(
                f"http://127.0.0.1:{port}", SHOWN[event.profile]
            )

    app.supervisor.bus.subscribe(rename)
    for card in app.screen.query(ProxyCard):
        card.update()


async def main(what: str, out: Path) -> None:
    random.seed(11)
    server = web.Server(backend)
    runner = web.ServerRunner(server)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
    store = make_store(port)
    app = PreholeApp(store)
    with tempfile.TemporaryDirectory() as folder:
        async with app.run_test(size=(120, 34)) as pilot, aiohttp.ClientSession() as session:
            await pilot.pause()
            disguise(app, port)
            camera = Camera(app, Path(folder), port)
            if what == "shots":
                out.mkdir(parents=True, exist_ok=True)
                await shots(app, pilot, session, camera, out)
            else:
                await demo(app, pilot, session, camera, Path(folder))
        camera.develop(1.5 if what == "shots" else 1)
        if what == "demo":
            await asyncio.to_thread(animate, Path(folder), out)
    await runner.cleanup()


async def shots(app, pilot, session, camera: Camera, out: Path) -> None:
    await send(app, session, 90, 0.05)
    task = asyncio.create_task(send(app, session, 30, 0.04))
    await asyncio.sleep(0.9)
    camera.shoot(out / "surface.png")
    await task
    await pilot.press("enter")
    await asyncio.sleep(0.6)
    camera.shoot(out / "traffic.png")
    await pilot.press("up", "enter")
    await asyncio.sleep(0.4)
    camera.shoot(out / "request.png")
    await pilot.press("escape")
    for key, name in (("3", "signin"), ("4", "rules"), ("5", "settings")):
        await pilot.press(key)
        await asyncio.sleep(0.4)
        if name == "rules":
            await pilot.press("t", *"DELETE", "space", *"/api/flow_runs/42")
            await asyncio.sleep(0.2)
        camera.shoot(out / f"{name}.png")
        if name == "rules":
            await pilot.press("escape")
        await asyncio.sleep(0.1)
    await pilot.press("1", "enter")
    await asyncio.sleep(0.4)
    await pilot.press("w")
    await asyncio.sleep(0.4)
    camera.shoot(out / "where.png")
    await pilot.press("escape", "escape", "escape")
    await asyncio.sleep(0.5)
    app.dig("github", "connect")
    await asyncio.sleep(0.6)
    camera.shoot(out / "connect.png")
    await pilot.press("escape")
    for slug in SHOWN:
        app.store.update(slug, shut)
    await app.supervisor.refresh()
    disguise(app, camera.port)
    await asyncio.sleep(2)
    camera.shoot(out / "shut.png")


def shut(profile: Profile) -> Profile:
    profile.enabled = False
    return profile


async def demo(app, pilot, session, camera: Camera, folder: Path) -> None:
    frames = 0

    async def film(seconds: float) -> None:
        nonlocal frames
        start = time.perf_counter()
        for shot in range(1, round(seconds * FPS) + 1):
            camera.shoot(folder / f"frame{frames:04}.png")
            frames += 1
            await asyncio.sleep(max(0, start + shot / FPS - time.perf_counter()))

    traffic = asyncio.create_task(send(app, session, 260, 0.055))
    await film(5)
    await pilot.press("enter")
    await film(3)
    await pilot.press("up", "up", "up", "enter")
    await film(2.5)
    await pilot.press("escape", "4")
    await film(1.5)
    await pilot.press("escape")
    await film(2.5)
    await traffic


def animate(folder: Path, out: Path) -> None:
    command = ["ffmpeg", "-y", "-loglevel", "error", "-framerate", str(FPS)]
    command += ["-i", str(folder / "frame%04d.png"), "-vf", "scale=1000:-1:flags=lanczos"]
    command += ["-c:v", "libwebp_anim", "-quality", "60", "-loop", "0", str(out)]
    subprocess.run(command, check=True)


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1], Path(sys.argv[2])))
