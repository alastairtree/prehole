---
hide: [navigation, toc]
---

<div class="hero" markdown>

# prehole

Local API proxies that handle the hard auth, show you every call,<br>and keep tools on a short leash.

[Quick start](quick-start.md){ .md-button .md-button--primary }
[On GitHub](https://github.com/alastairtree/prehole){ .md-button }

</div>

![Requests from three tools falling down the hole, then one of them up close](assets/demo.webp){ .shot }

```bash
uv tool install prehole
```

Point a tool at `http://127.0.0.1:7735` instead of at the real API. Prehole signs in, keeps the token
fresh, and passes the request on. The tool never sees a credential worth stealing.

An API behind your company's single sign-on, for an AI agent that may read but not change:

```bash
prehole add https://api.example.com --recipe oidc --name reports --read-only
prehole login reports
prehole exec reports -- claude "What changed in this week's report?"
```

- **Get behind single sign-on.** Prehole signs in with your browser once and renews tokens before they expire, for
  [any API that wants OpenID Connect](guides/single-sign-on.md) and any tool that cannot do it.
- **See every call.** Watch what a CLI, an SDK or [an AI agent](guides/ai-agents.md) really sends,
  live or afterwards. Logs are in formats other tools read.
- **Say no.** Read-only with one key. Allow and deny lists by path. A refused request never leaves
  your machine.
- **Keep the keys.** API keys and tokens go in at prehole and stay there.
- **Reach what only a server can.** [Send requests through ssh](guides/ssh-tunnel.md) with `--via me@server`; the tool still
  talks to a local port.
- **Set it up once, for everyone.** [Share a proxy](guides/sharing.md) as a link: address, sign-in and rules, none of
  your secrets.

Ready-made for [GitHub, OpenAI and Anthropic](guides/tools.md), and for [Prefect](guides/prefect.md).
