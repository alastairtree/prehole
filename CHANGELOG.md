# Changelog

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
