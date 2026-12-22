# Configuration

Each backend is one TOML file, `~/.prehole/profiles/<name>.toml`. It never holds a secret, so you
can read it, keep it in git, or send it to a colleague. Change it in the terminal UI, with
`prehole set NAME KEY=VALUE`, or in an editor (`prehole edit NAME`). A running prehole picks up a
changed file within a second.

```toml
schema = 1
name = "Reports API"
url = "https://reports.example.com/v2"

[listen]
port = 7735

[headers.set]
X-API-Key = "{secret:api_key}"

[policy]
read_only = true
```

Only what differs from the defaults needs to be there.

## Top level

| Key | Default | |
| --- | --- | --- |
| `name` | the host name | The friendly name |
| `url` | | The backend, with an optional base path. A request for `/x` goes to `<url>/x` |
| `enabled` | `true` | Start it when prehole starts |
| `recipe` | | The recipe it was made from |
| `notes` | | Anything you want to remember |

## `[listen]`: the local side

| Key | Default | |
| --- | --- | --- |
| `port` | chosen when created | `0` picks a random free port on every start |
| `external` | `false` | Accept connections from other machines. Opening the firewall is up to you |
| `https` | `false` | Serve HTTPS |
| `cert` | `"auto"` | `auto` makes a self-signed certificate and reuses it. Or the name of one from `prehole certs`, or the path of a PEM file |
| `key` | | The private key's path, when `cert` is a path |

## `[local_auth]`: what tools must present

| Key | Default | |
| --- | --- | --- |
| `mode` | `"basic"` | `basic`, `header` or `none` |
| `header` | `"X-API-Key"` | The header for `mode = "header"` |
| `websocket_message` | `false` | Also accept the credentials in the first websocket message, `{"type": "auth", "token": "user:password"}` |

The user, password and key are generated. See or change them with `prehole creds NAME`. They are
removed from the request before it goes to the backend.

With `mode = "none"`, any program on your machine can use the proxy. Web pages cannot: prehole
refuses requests that a browser makes on behalf of another site.

## `[oauth]`: sign in with OAuth 2 or OpenID Connect

| Key | Default | |
| --- | --- | --- |
| `issuer` | | The identity provider. The rest is discovered from it |
| `authorize_url`, `token_url` | | For providers without discovery |
| `client_id` | `"prehole"` | A client secret, if there is one: `prehole secret NAME client_secret` |
| `flow` | `"browser"` | Or `client_credentials`, for a service account |
| `scopes` | `["openid"]` | Add `offline_access` for a longer sign-in, where the provider offers it |
| `audience` | | Sent with the sign-in, for providers that want it |
| `extra_params` | | More parameters for the sign-in address |
| `redirect_host` | `"127.0.0.1"` | Or `localhost`, for providers that only accept that |
| `redirect_port` | `7734` | Where the browser comes back to. Register `http://127.0.0.1:7734/callback` with the provider |
| `redirect_path` | `"/callback"` | |
| `send` | `"access_token"` | Or `id_token`, for backends that check that |

## `[headers]`: change requests

| Key | Default | |
| --- | --- | --- |
| `set` | | Headers to add or replace, e.g. `Authorization = "Bearer {secret:token}"` |
| `remove` | | Headers to drop |

`{secret:NAME}` comes from the secrets file (`prehole secret NAME KEY`), and `{env:NAME}` from
prehole's environment.

## `[policy]`: what may go through

| Key | Default | |
| --- | --- | --- |
| `read_only` | `false` | Refuse everything that is not `GET`, `HEAD` or `OPTIONS` |
| `read_only_allow` | | Exceptions, for APIs that read with `POST` |
| `allow` | | When not empty, something here must match |
| `deny` | | Always wins |

See [Rules](rules.md).

## `[backend]`: the far side

| Key | Default | |
| --- | --- | --- |
| `verify_tls` | `true` | `false` accepts any certificate. Prefer `ca_file` |
| `ca_file` | | A PEM file to trust as well as the system's certificates |
| `rewrite_urls` | `true` | Turn the backend's own URLs in JSON responses, redirects and `Link` headers into local ones, so that clients that follow them stay with the proxy |
| `strip_cookies` | automatic | Keep the backend's cookies from the client. By default when prehole signs the requests |
| `mask_credentials` | `true` | Blank out the real credential if a response echoes it |
| `connect_timeout` | `30` | Seconds |

## `[logging]`

| Key | Default | |
| --- | --- | --- |
| `access` | `true` | One line per request, in the combined log format |
| `bodies` | `false` | Whole requests and responses, as a HAR file |
| `max_mb` | `20` | Per file. A file that would grow past it drops its oldest half |
| `keep_days` | `14` | Older files are deleted |

Files are in `~/.prehole/logs/<name>/`, one per day.

## `[client.env]`: how tools connect

What `prehole env` and `prehole exec` set, besides `PREHOLE_URL`, `PREHOLE_USER` and
`PREHOLE_PASSWORD`. Values may use `{url}`, `{host}`, `{port}`, `{user}`, `{password}` and `{key}`.

```toml
[client.env]
REPORTS_URL = "{url}"
```

## Sharing

```bash
prehole share reports          # a link to paste in a chat, and where the file is
prehole import 'prehole:…'     # on the other side; a file works too
```

Your friend signs in, or supplies the API key, for themselves. Importing shows what the profile
does before it is saved.

## Files

| Path in `~/.prehole` | |
| --- | --- |
| `profiles/` | Safe to share |
| `secrets/` | Local credentials, API keys and tokens. Never share it |
| `logs/` | Traffic logs |
| `certs/` | Certificates prehole made |

`PREHOLE_HOME` moves the folder.
