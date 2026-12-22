# Prefect behind single sign-on

The Prefect CLI can send an API key or a fixed user name and password. It cannot sign in with a
browser, and it cannot renew a token that lasts five minutes. So when a Prefect server sits behind
Keycloak, Entra ID or Okta, the CLI is locked out.

Prehole signs in for it. The CLI talks to a local address with throwaway credentials, and prehole
swaps them for a fresh token on every request.

```text
prefect CLI ──basic auth──> 127.0.0.1:7735 ──bearer token──> https://platform.example.org/pipelines
                                 prehole
```

## Set it up

You need one thing from whoever runs the identity provider: a **public client** that prehole can
sign in with ([how to make one](#the-keycloak-client)). Then:

```bash
prehole add https://platform.example.org/pipelines --recipe prefect --name prefect
```

Give the address of the Prefect UI. Prehole looks at how it sends browsers to sign in, and finds
the identity provider by itself. Then sign in, once:

```bash
prehole login prefect
```

## Use it

Run any Prefect command through it:

```bash
prehole exec prefect -- prefect work-pool ls
```

Or start prehole in one terminal (`prehole`), and point your shell at it in another:

```bash
eval "$(prehole env prefect)"
prefect deployment run 'my-flow/my-deployment' --watch
prefect events stream
```

`prehole env` sets `PREFECT_API_URL` and `PREFECT_API_AUTH_STRING`. Everything that uses Prefect's
client works: the CLI, your own scripts, `flow.serve()`, workers, and the websockets for events and
logs.

!!! note "How long it lasts"
    Prehole renews the token shortly before it expires, whether or not there is traffic. You sign in
    again when the *session* at the identity provider ends, for example weekly. It survives closing
    and reopening prehole.

## Read-only

```bash
prehole read-only prefect on
```

Prefect *reads* with `POST /flow_runs/filter` and friends, so simply blocking `POST` would break
every `ls`. The recipe knows which calls only read. With read-only on, `prefect flow-run ls` works
and `prefect flow-run delete` gets a `403` that says why. That makes a good leash for an AI agent
you ask to investigate a failed run.

## The Keycloak client

Create this in the realm your Prefect server uses:

| Setting | Value |
| --- | --- |
| Client ID | `prehole` |
| Client authentication | Off (a public client) |
| Authentication flow | Standard flow only |
| Valid redirect URIs | `http://127.0.0.1:7734/callback` |
| Proof Key for Code Exchange (Advanced) | `S256` |

It holds no secret, and it can only send people back to their own machine.

### On prefect-swarm-data-platform

The platform's default configuration needs no other change. It does not need API keys
(`APIKEY_AUTH_ENABLED` can stay `false`), and every client of its realm already gets the audience
oauth2-proxy asks for. Add the client in the admin console (*User admin* on the homepage), or put
it in your site's `hooks/keycloak.sh`, so that every deploy makes sure it exists:

```bash
# hooks/keycloak.sh: sourced by kc-admin.sh on every deploy
prehole_id=$(client_id_of prehole)
[ -n "$prehole_id" ] || prehole_id=$(kc create clients -r "$REALM" -i -s clientId=prehole)
kc update "clients/$prehole_id" -r "$REALM" \
    -s name="Prehole (local API proxy)" -s enabled=true -s protocol=openid-connect \
    -s publicClient=true -s standardFlowEnabled=true -s directAccessGrantsEnabled=false \
    -s implicitFlowEnabled=false -s serviceAccountsEnabled=false \
    -s 'redirectUris=["http://127.0.0.1:7734/callback"]' \
    -s 'attributes."pkce.code.challenge.method"=S256'
```

People still need the realm role `prefect-user`. Without it they can sign in, but Prefect answers
`403`.

For a development platform with its self-signed certificate, trust that certificate only:

```bash
prehole set prefect backend.ca_file=/srv/swarm-data-platform/platform/certs/tls.crt
```

## When it does not work

| You see | It means |
| --- | --- |
| `Invalid parameter: redirect_uri` in the browser | The client does not list `http://127.0.0.1:7734/callback` exactly |
| `Client not found` in the browser | There is no client called `prehole` in the realm. Another name? `prehole set prefect oauth.client_id=NAME` |
| `401` from the backend after signing in | The token lacks the audience the platform's proxy checks. Add an audience mapper for its client |
| `403` from the backend | You are signed in, but your account lacks the role |
| `511` from prehole | The session ended: `prehole login prefect` |
