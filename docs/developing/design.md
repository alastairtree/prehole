# Design

Prehole runs one small HTTP server per backend on a loopback port. A request comes in, its local
credentials are checked and removed, the policy decides, the real credentials are added, and the
request is streamed to the backend. Everything that happens is published on a bus that the logs,
the statistics and the terminal UI listen to.

```text
client ──> listener ──> host check ──> local auth ──> policy ──> sign ──> backend
                                                                   ▲          │
                          bus <── exchange events                  │          ▼
                    (logs, stats, UI)                        authenticator   rewrite ──> client
```

## Modules

| Module | What it does |
| --- | --- |
| `profile.py`, `secrets.py`, `paths.py` | The data: a shareable profile, its private half, and where they live |
| `store.py` | Loads, saves, duplicates, exports and imports profiles and secrets. To change a profile use `Store.update`, which keeps others out meanwhile |
| `shell.py` | Quoting and assignments for bash, zsh, fish and PowerShell: everything prehole offers to paste |
| `recipes.py` | Ready-made starting points for well-known APIs. The only product-specific code |
| `engine/policy.py` | Path checks and allow/deny/read-only rules |
| `engine/graphql.py` | Whether a GraphQL body only reads, for read-only mode |
| `engine/rewrite.py`, `engine/masker.py` | Streaming replacement of backend URLs and echoed credentials in responses |
| `engine/server.py` | `ProxyServer`: one profile's listener and forwarding |
| `engine/supervisor.py` | All proxies: start, stop, enable, disable, live reload of changed files |
| `engine/stats.py` | Counters and rates for one proxy |
| `engine/events.py` | `Exchange`, `Event`, `Bus` |
| `auth/base.py` | The `Authenticator` protocol the engine signs requests with |
| `auth/oauth.py`, `auth/login.py`, `auth/discovery.py` | Token lifecycle, browser sign-in, finding out how a backend wants to be signed in to |
| `tls.py` | Client TLS contexts (system trust store), local certificates |
| `logs/` | Access log, HAR capture, retention, reading them back |
| `cli/` | Every feature as a one-liner; `cli/__init__.py` opens the UI without loading them |
| `tui/` | The terminal UI |

`engine`, `auth` and `logs` never import `cli` or `tui`.

## Files

```text
~/.prehole/                      PREHOLE_HOME overrides it. Folders 0700, files 0600
  profiles/<slug>.toml           safe to share
  secrets/<slug>.json            local credentials, API keys, tokens. Never shared
  logs/<slug>/2026-01-31.log     access log, combined log format
  logs/<slug>/2026-01-31.har     full traffic, when turned on
  certs/<name>.pem, <name>.key   generated certificates
  run/<slug>.json                {"pid", "url", "started_at"} of a running proxy
```

Files are replaced atomically (temporary file in the same folder, `os.replace`), and created with
mode 0600 rather than changed to it afterwards. TOML comments a person added survive a save.

The supervisor polls the modification times of profiles and secrets once a second. That is how
`prehole disable x` or `prehole login x` in one terminal takes effect in another.

## Rules of the engine

### Listening

- Loopback only (`127.0.0.1` and, when the machine has it, `::1` on the same port) unless
  `listen.external`.
- On loopback the `Host` header must name `127.0.0.1`, `localhost`, `[::1]` or a name under
  `.localhost` (always this machine, RFC 6761), otherwise `421`. This stops DNS rebinding.
  `host.docker.internal`, `gateway.docker.internal` and `host.containers.internal` are accepted
  too, but only when local credentials are asked for, as their DNS is not ours.
- A tool may use a proxy as its HTTP proxy (`gh` does, under `prehole exec`): of an
  absolute-form target only path and query are used.
- In `basic` mode, a request with `Sec-Fetch-Site: cross-site` or `same-site` gets `403`, as a
  browser can resend stored credentials for another site's page. `Origin` alone is not looked at
  there, and `header` mode needs no check.
- With `local_auth.mode = "none"`, a request that a browser says comes from another site
  (`Origin` that is not this proxy, or `Sec-Fetch-Site: cross-site`/`same-site`) gets `403`. A web
  page must not be able to drive a proxy that asks for no credentials.
- Port 0 picks a free port. A port in use is an error on that proxy, never on the others.

### Local credentials

- Compared in constant time. Missing or wrong: `401`, with `WWW-Authenticate: Basic
  realm="prehole"` in basic mode. The request never reaches the backend.
- In `header` mode the key may follow `Bearer` or `token` (as `gh` sends it).
- The credential header is always removed before forwarding. In `basic` mode that is
  `Authorization`; in `header` mode the configured header only, so a client's own `Authorization`
  still passes; in `none` mode nothing is removed.
- `websocket_message`: a websocket without the header is accepted, and its first message must be a
  JSON object with `"type": "auth"` and a `token` that is `user:password` (or the key), within 10
  seconds, or it is closed with 1008. A local credential in such a first message is replaced by
  `null` before the message goes to the backend, however the client was authenticated.

### Paths and policy

- The path is matched after percent-decoding once. A path is refused with `400` if it has a dot
  segment (`.`/`..`, encoded or not, also in a second level of encoding), an encoded `/` or `\`, a
  raw backslash, a control character, or invalid UTF-8. So what the policy saw is what the
  backend gets. What is forwarded is the original encoding, byte for byte.
- Consecutive slashes are matched as one, trailing slashes are kept and a rule matches with or
  without one. `;parameters` are ignored in matching.
- Rules: `"[METHOD[,METHOD]] pattern"`. No method means every method. `*` matches within a
  segment, `**` across segments, `?` one character. A rule for `GET` covers `HEAD`. `/x/**` also matches `/x`. A pattern that
  starts with `re:` is a regular expression for the whole path. Matching is case sensitive for
  paths; **deny** rules are matched case insensitively, as some backends ignore case. The path is
  the one the client uses (without the backend's base path).
- Order: `deny` wins; then read-only; then, if `allow` is not empty, something must match it.
- Read-only lets `GET`, `HEAD` and `OPTIONS` through, plus what `read_only_allow` matches. A
  websocket (method `WS`) can carry writes, so read-only refuses it unless listed.
- `GRAPHQL pattern`, in `read_only_allow` only, lets a `POST` through read-only mode when
  `engine/graphql.py` finds nothing but queries in its body. The policy answers "refused, unless
  the body says so" (`Decision.graphql`), so a caller that does not look fails closed. The body is
  held (1 MB at most), checked, and those bytes are sent. In doubt it is refused.
- `X-HTTP-Method-Override`, `X-Method-Override` and `X-HTTP-Method` are refused in read-only mode
  or when any rule is set, unless they repeat the real method. `X-Original-URL` and
  `X-Rewrite-URL` are refused then too. `_` counts as `-` in these names. `CONNECT` and `TRACE`
  are always refused.
- A deny rule for `GET` also denies the websocket (`WS`) handshake; an allow rule for `GET` does
  not let a websocket through.
- When the policy or the local credentials change, open websockets that would now be refused are
  closed with 1008; so are all of them when the profile is disabled.
- A refusal is `403` with JSON: `{"error": "denied_by_prehole", "message": ..., "rule": ...}`.

### Forwarding

- The backend is fixed by the profile. The request's authority or an absolute-form target can never
  change it. Redirects are passed back, never followed.
- Bodies are streamed both ways, without a size limit or a read timeout. A `Transfer-Encoding`
  other than `chunked` is refused (`400` from a client, `502` from a backend).
- Header bytes that are not UTF-8 pass unchanged. A control character in a backend's header is a
  `502`.
- Hop-by-hop headers (and those named by `Connection`) are dropped. `Host` is the backend's. No
  `X-Forwarded-*`, `Via` or default headers are added: the backend sees what the client would have
  sent. Repeated headers stay repeated.
- `headers.remove`, then `headers.set` (with `{secret:X}`/`{env:X}` resolved), then the
  authenticator's headers. An unresolvable placeholder is a `502` that names it.
- A `401` from the backend asks `Authenticator.rejected()`. If it says so, the request is sent once
  more, provided its body was small enough to keep (1 MB). A longer body is not retried.
- `SignInRequired` gives the client `511 Network Authentication Required` with JSON that says to
  run `prehole login <slug>`. A backend that cannot be reached gives `502`, a connect timeout `504`.
  Every response prehole made itself has the header `X-Prehole-Error: <code>`.
- `HTTPS_PROXY`/`NO_PROXY` and the system's proxy settings are honoured for the backend. `.netrc`
  is **never** read (so never `trust_env=True`).
- Websockets: subprotocols, text, binary, close codes and reasons pass both ways.

### Responses

- URL rewriting: in JSON bodies (`application/json`, `*+json`, `application/x-ndjson`), `Location`,
  `Content-Location` and `Link` headers, URLs of the backend (its origin *and* base path) become
  the local address the client used. `https:\/\/` (escaped JSON) and `wss://` count too, as does an
  explicit default port. `https://api.example.com.evil.org`, `https://api.example.com:8443`,
  `/v10` when the base path is `/v1`, are other places and are left alone. It works on the stream,
  across chunk boundaries, without holding the whole body. The request's `Accept-Encoding` is
  reduced to encodings we can undo (gzip, deflate); the rewritten body goes out uncompressed.
- A body that is rewritten, or is text that may be masked, loses `Accept-Ranges` and its digest
  headers, and a strong `ETag` becomes weak (the `W/` is removed again from `If-Match`,
  `If-None-Match` and `If-Range` on the way in). If a `GET` with `Range` is answered `206` with
  such a body, the request is sent again without `Range`. Other `206` bodies pass.
- `strip_cookies`: `Set-Cookie` is dropped when prehole signs the requests. When kept, its `Domain`
  is removed and, over http, `Secure` too, so the client can use it.
- `mask_credentials`: an echo of a credential prehole added is replaced by `[masked by prehole]` in
  the reason phrase, response headers, websocket messages from the backend and every body that can
  be decoded, whatever its type, also when written with `\uXXXX`, `%XX`, `&#N;` or `\/` escapes.
  A body in an encoding prehole cannot undo (`br`, `zstd`), which it did not ask for, passes
  through untouched. A credential split over two ranges or two websocket messages is not found.

### Exchanges

Captured headers have credentials masked (`Authorization: Basic ••••`, cookies, any header a
secret went into, common API key headers, and query parameters such as `access_token`, `api_key`,
`token`, `key`, `signature`). The bus never carries a credential, so nothing downstream can leak
one. Bodies are captured as sent, up to 64 KB for the UI, or up to `logging.max_mb / 4` when
`logging.bodies` is on. A compressed body is captured decoded. Once the logs have an exchange,
its bodies in the history are cut to 64 KB, and a proxy's history holds at most 32 MB of them.

## Pointing tools at a proxy

A tool's variables come from the profile's recipe, with the profile's `client.env` over them (an
empty value takes one away), so a profile gets what a newer prehole adds. `client.exec_env`, and
the recipe's, are only for `prehole exec`: they reach too far for a whole shell, as `HTTP_PROXY`
does. `ProxyServer.client_vars()` keeps tool, general (`PREHOLE_*`) and exec-only ones apart.
`prehole env` prints the first two.

A recipe's exec variables are set only when the command is the recipe's own tool, as `HTTP_PROXY` would break whatever else
runs under `exec`. For any other command, the person's own value of an exec variable that carries a credential is taken away.
So is that of a variable the profile empties. A request with a whole URL that is not this proxy's address gets a `421`: a tool
that has prehole as its HTTP proxy must not send another server's data to the backend.

When the exec variables make the proxy the command's `HTTP_PROXY`, `localhost` entries are taken
out of its `NO_PROXY`: they cover `*.localhost`, and would send the tool straight past prehole.

## Logs

- The access log is the *combined log format* with two extra fields, which common tools accept:
  the duration in microseconds (Apache's `%D`) and the verdict:
  `127.0.0.1 - mole-shaft [22/Dec/2026:10:00:00 +0000] "GET /api/x HTTP/1.1" 200 512 "-" "curl/8" 1234 forwarded`
  Quotes, backslashes and control characters in fields are escaped, so a client cannot forge lines.
- The HAR file is valid HAR 1.2 after every append: an append overwrites the closing brackets.
  Each entry is on a line of its own.
- One file per backend per day (local time). A file that would pass `max_mb` drops its oldest half,
  so it always holds the most recent traffic. Files older than `keep_days` are deleted at start
  and at midnight.
- A log that cannot be written never fails a request; it is reported once on the bus.
- Clearing runs on the writer thread, after what is queued, under the same file locks as writing,
  and deletes only the files `log_files()` names (a link, never what it points to). The
  supervisor forgets the history and statistics in the same step; exchanges still running are
  kept and logged afterwards.

## Security model

Prehole keeps the real credential out of a tool's environment, arguments, output and requests, and
limits what the tool can do with it. It does not protect against a program that can read your
files: something running as you can open `~/.prehole/secrets`. Run untrusted agents as another
user or in a container, and give them the proxy's address only.
