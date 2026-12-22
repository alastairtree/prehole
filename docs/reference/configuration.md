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

## How this page, the file and the settings tab fit together

There is one set of settings, seen two ways. A profile file holds them in TOML tables such as
`[listen]`. In the terminal UI, open a proxy and press ++5++ for the settings tab: each group
there names its table, and **docs ↗** opens that section of this page.

The corner of the settings tab shows the file key of the setting you are on (`listen.port`). Press
++k++ (++f1++ while typing in a text box), or click it, to open that setting here.

In the tables below, **In the UI** is the label to look for. A label alone is on the settings tab
(++5++). Some settings are edited where they are used, and say which tab. A dash means the file
(or `prehole set`) is the only way.

## Top level { #top-level }

| Key | Default | In the UI | |
| --- | --- | --- | --- |
| `name`{ #name } | the host name | name | The friendly name |
| `url`{ #url } |  | backend address | The backend, with an optional base path. A request for `/x` goes to `<url>/x` |
| `enabled`{ #enabled } | `true` | open (also ++space++ on the surface) | Start it when prehole starts |
| `recipe`{ #recipe } |  | - | The recipe it was made from |
| `notes`{ #notes } |  | notes | Anything you want to remember |

## `[listen]`: the local side { #listen }

The **local port** group.

| Key | Default | In the UI | |
| --- | --- | --- | --- |
| `port`{ #listen-port } | chosen when created | port | `0` picks a random free port on every start |
| `external`{ #listen-external } | `false` | other machines | Accept connections from other machines. Opening the firewall is up to you |
| `https`{ #listen-https } | `false` | https | Serve HTTPS |
| `cert`{ #listen-cert } | `"auto"` | certificate | `auto` makes a self-signed certificate and reuses it. Or the name of one from `prehole certs`, or the path of a PEM file |
| `key`{ #listen-key } |  | private key | The private key's path, when `cert` is a path |

## `[local_auth]`: what tools must present { #local-auth }

The **local credentials** group.

| Key | Default | In the UI | |
| --- | --- | --- | --- |
| `mode`{ #local-auth-mode } | `"basic"` | tools sign in with | `basic` (username and password), `header` (a key in a header) or `none` (nothing) |
| `header`{ #local-auth-header } | `"X-API-Key"` | key header | The header for `mode = "header"` |
| `websocket_message`{ #local-auth-websocket-message } | `false` | websocket message | Also accept the credentials in the first websocket message, `{"type": "auth", "token": "user:password"}` |

The user, password and key are generated. See or change them on the connect tab (++2++) or with
`prehole creds NAME`. They are removed from the request before it goes to the backend.

With `mode = "none"`, any program on your machine can use the proxy. Web pages cannot: prehole
refuses requests that a browser makes on behalf of another site.

## `[oauth]`: sign in with OAuth 2 or OpenID Connect { #oauth }

The **single sign-on** group, shown for a proxy that has an `[oauth]` table. Signing in, and the
token's life, are on the backend sign-in tab (++3++).

| Key | Default | In the UI | |
| --- | --- | --- | --- |
| `issuer`{ #oauth-issuer } |  | provider | The identity provider. The rest is discovered from it |
| `authorize_url`{ #oauth-authorize-url } |  | authorize address | For providers without discovery |
| `token_url`{ #oauth-token-url } |  | token address | For providers without discovery |
| `client_id`{ #oauth-client-id } | `"prehole"` | client id | A client secret, if there is one: `prehole secret NAME client_secret` |
| `flow`{ #oauth-flow } | `"browser"` | sign-in style | Or `client_credentials`, for a service account |
| `scopes`{ #oauth-scopes } | `["openid"]` | scopes | Add `offline_access` for a longer sign-in, where the provider offers it |
| `audience`{ #oauth-audience } |  | audience | Sent with the sign-in, for providers that want it |
| `extra_params`{ #oauth-extra-params } |  | extra parameters | More parameters for the sign-in address. In the UI: `name=value ;; name=value` |
| `redirect_host`{ #oauth-redirect-host } | `"127.0.0.1"` | callback host | Or `localhost`, for providers that only accept that |
| `redirect_port`{ #oauth-redirect-port } | `7734` | callback port | Where the browser comes back to. Register `http://127.0.0.1:7734/callback` with the provider |
| `redirect_path`{ #oauth-redirect-path } | `"/callback"` | callback path | The path of that address |
| `send`{ #oauth-send } | `"access_token"` | send which token | Or `id_token`, for backends that check that |

## `[headers]`: change requests { #headers }

The **headers** group.

| Key | Default | In the UI | |
| --- | --- | --- | --- |
| `set`{ #headers-set } |  | add headers | Headers to add or replace, e.g. `Authorization = "Bearer {secret:token}"`. In the UI, one `Name: value` per line |
| `remove`{ #headers-remove } |  | remove headers | Headers to drop |

`{secret:NAME}` comes from the secrets file, and `{env:NAME}` from prehole's environment. Give a
secret its value on the backend credentials tab (++3++) or with `prehole secret NAME KEY`.

## `[policy]`: what may go through { #policy }

Edited on the rules tab (++4++), not in the settings.

| Key | Default | In the UI | |
| --- | --- | --- | --- |
| `read_only`{ #policy-read-only } | `false` | 4 rules: read-only | Refuse everything that is not `GET`, `HEAD` or `OPTIONS` |
| `read_only_allow`{ #policy-read-only-allow } |  | 4 rules: read-only lets by | Exceptions, for APIs that read with `POST` |
| `allow`{ #policy-allow } |  | 4 rules: allow only | When not empty, something here must match |
| `deny`{ #policy-deny } |  | 4 rules: refuse | Always wins |

See [Rules](rules.md).

## `[backend]`: the far side { #backend }

The **talking to the backend** group.

| Key | Default | In the UI | |
| --- | --- | --- | --- |
| `verify_tls`{ #backend-verify-tls } | `true` | check certificate | `false` accepts any certificate. Prefer `ca_file` |
| `ca_file`{ #backend-ca-file } |  | extra CA file | A PEM file to trust as well as the system's certificates |
| `rewrite_urls`{ #backend-rewrite-urls } | `true` | rewrite addresses | Turn the backend's own URLs in JSON responses, redirects and `Link` headers into local ones, so that clients that follow them stay with the proxy |
| `strip_cookies`{ #backend-strip-cookies } | automatic | drop cookies | Keep the backend's cookies from the client. By default when prehole signs the requests |
| `mask_credentials`{ #backend-mask-credentials } | `true` | mask echoes | Blank out the real credential if a response echoes it |
| `connect_timeout`{ #backend-connect-timeout } | `30` | connect timeout | Seconds |

## `[logging]` { #logging }

The **logs** group.

| Key | Default | In the UI | |
| --- | --- | --- | --- |
| `access`{ #logging-access } | `true` | request log | One line per request, in the combined log format |
| `bodies`{ #logging-bodies } | `false` | record bodies | Whole requests and responses, as a HAR file |
| `max_mb`{ #logging-max-mb } | `20` | size limit | Megabytes per file. A file that would grow past it drops its oldest half |
| `keep_days`{ #logging-keep-days } | `14` | keep for | Days. Older files are deleted |

Files are in `~/.prehole/logs/<name>/`, one per day. To delete them all, press ++shift+x++ on the
traffic tab (++1++), or run `prehole logs NAME --clear`.

## `[client]`: variables for tools { #client }

The **variables for tools** group.

| Key | Default | In the UI | |
| --- | --- | --- | --- |
| `env`{ #client-env } |  | extra variables | Variables that `prehole env` and `prehole exec` set, besides `PREHOLE_URL` and the local credentials. In the UI, one `NAME=value` per line |
| `exec_env`{ #client-exec-env } |  | only for exec | More variables, only for the command that `prehole exec` runs. For those that would upset other tools in a whole shell, such as `HTTP_PROXY` |

Values may use `{url}`, `{host}`, `{port}`, `{user}`, `{password}` and `{key}`, which become this
proxy's address and local credentials.

```toml
[client.env]
REPORTS_URL = "{url}"
```

A [recipe](../guides/tools.md) brings variables of its own, such as `GITHUB_API_URL`. They are not in the file, so
they stay up to date with prehole. A value here replaces the recipe's one, and an empty one (`GITHUB_API_URL = ""`)
leaves it out, and `prehole exec` then removes one of your own by that name too. `prehole show NAME` lists them all.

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
