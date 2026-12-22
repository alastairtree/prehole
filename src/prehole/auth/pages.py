"""The page a browser sign-in ends on: self-contained, escaped and locked down."""

from __future__ import annotations

import html
import secrets

from aiohttp import web

_STYLE = """
:root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;flex-direction:column;align-items:center;
justify-content:center;padding:2rem;background:#0d0b14;color:#e9e6f2;text-align:center;
font:1rem/1.6 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
h1{font-size:1.8rem;margin:2rem 0 .5rem;color:#ffb454}
body.bad h1{color:#ff7a85}
p{max-width:34rem;margin:.25rem 0;overflow-wrap:anywhere}
.hole{position:relative;width:14rem;height:14rem}
.hole i{position:absolute;border-radius:50%;border:2px solid #7ee0d0;
inset:calc(var(--n)*1rem);opacity:calc(1 - var(--n)*.13);
animation:sink 3.2s ease-in-out infinite;animation-delay:calc(var(--n)*-.45s)}
.hole i:nth-child(even){border-color:#ffb454}
.hole b{position:absolute;inset:6rem;border-radius:50%;background:#000;
box-shadow:0 0 2rem .5rem #000}
body.bad .hole i{border-color:#ff7a85;animation:none}
.hole i:nth-child(1){--n:0}.hole i:nth-child(2){--n:1}.hole i:nth-child(3){--n:2}
.hole i:nth-child(4){--n:3}.hole i:nth-child(5){--n:4}.hole i:nth-child(6){--n:5}
@keyframes sink{50%{transform:scale(.9);opacity:.2}}
@media (prefers-reduced-motion:reduce){.hole i{animation:none}}
"""

# The code and state are in the address: take them out of the bar and the history.
_SCRIPT = "history.replaceState(null,'',location.pathname)"


def _page(title: str, lines: list[str], *, bad: bool, status: int) -> web.Response:
    nonce = secrets.token_urlsafe(16)
    rings = "<i></i>" * 6
    paragraphs = "".join(f"<p>{html.escape(line, quote=False)}</p>" for line in lines)
    body = (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{html.escape(title)} · prehole</title>"
        f'<style nonce="{nonce}">{_STYLE}</style></head>'
        f'<body class="{"bad" if bad else "good"}">'
        f'<div class="hole" aria-hidden="true">{rings}<b></b></div>'
        f"<h1>{html.escape(title, quote=False)}</h1>{paragraphs}"
        f'<script nonce="{nonce}">{_SCRIPT}</script></body></html>'
    )
    csp = (
        f"default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    )
    return web.Response(
        status=status,
        text=body,
        content_type="text/html",
        charset="utf-8",
        headers={
            "Content-Security-Policy": csp,
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
            "Connection": "close",
        },
    )


def success_page() -> web.Response:
    return _page(
        "You're through.",
        ["You can close this tab and go back to your terminal."],
        bad=False,
        status=200,
    )


def error_page(
    message: str, *, title: str = "That didn't work.", status: int = 400
) -> web.Response:
    return _page(title, [message, "Go back to your terminal."], bad=True, status=status)
