# Changelog

## 0.2.0

The terminal. Run `prehole`.

- Every proxy as a card, with its requests passing through live, counts per method, and the state of
  the sign-in. Open, shut or make one read-only with one key.
- Dig into a proxy: live and past traffic with a filter, connection settings, sign-in, rules with a
  place to try them, and every setting.
- Dig into a request: headers, highlighted bodies, copy as curl, send again, or make a rule of it.
- A guided first start that finds out by itself how a backend signs in.
- Field notes, for those who like to look around.
- Profiles with hidden characters are refused on import, and changes made from two places at once are
  both kept.
- What is copied for a shell suits the one in use: PowerShell on Windows, and fish.
- Python 3.15. Linux, macOS and Windows are all tested, on every Python.

## 0.1.0

The engine, and every feature from the command line.

- Local proxies on loopback ports, with generated basic auth, a header key, or no auth.
- OAuth 2 and OpenID Connect sign-in in the browser, with tokens renewed before they expire.
- API keys and other headers added to requests, kept from the tools that use them.
- Read-only mode, allow and deny lists.
- Websockets, streaming, and backend URLs in responses rewritten to local ones.
- Access logs in the combined log format, full captures as HAR, 20 MB a file and 14 days by default.
- `prehole exec` and `prehole env` to point tools at a proxy.
- Recipes for Prefect, GitHub, OpenAI and Anthropic. Profiles to share with a link.
- Local HTTPS, and a choice of trust for backends with a private or self-signed certificate.
