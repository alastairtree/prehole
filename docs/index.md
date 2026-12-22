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
uv tool install git+https://github.com/alastairtree/prehole
```

Point a tool at `http://127.0.0.1:7735` instead of at the real API. Prehole signs in, keeps the token
fresh, and passes the request on. The tool never sees a credential worth stealing.

- **Tools that cannot do OAuth can.** Prehole does the browser sign-in once and renews tokens
  before they expire. It fixes the [Prefect CLI behind single sign-on](guides/prefect.md), without
  changing the CLI.
- **See every call.** Watch what a CLI, an SDK or [an AI agent](guides/ai-agents.md) really sends,
  live or afterwards. Logs are in formats other tools read.
- **Say no.** Read-only with one key. Allow and deny lists by path. A refused request never leaves
  your machine.
- **Keep the keys.** API keys and tokens go in at prehole and stay there.
