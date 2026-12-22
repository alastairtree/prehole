# An API behind single sign-on

Your company's API wants a token from Keycloak, Entra ID, Okta or another OpenID Connect provider. A browser can get
one. Your script, your CLI or your AI agent cannot, and a token you paste in is out of date within minutes.

Prehole signs in once, with your browser, and keeps the token fresh. Tools talk to a local address and never see it:

```text
your tool or agent ──local password──> 127.0.0.1:7735 ──bearer token──> https://api.example.com
                                          prehole
                                    GET goes through
                                    DELETE does not
```

## Set it up

```bash
prehole add https://api.example.com --recipe oidc --name reports --read-only
```

Prehole looks at how the API sends people to sign in, and usually finds the identity provider by itself. If it does
not, name it with `--oidc-issuer https://login.example.com/realms/work`.

`--read-only` lets only reads through: `GET`, `HEAD` and `OPTIONS`. That makes it a safe thing to hand to a tool you
do not fully trust. ++r++ switches it, in the terminal.

The provider has to know prehole, once per organisation: [a public client](#the-client-at-your-identity-provider). Then
sign in:

```bash
prehole login reports
```

Your browser opens. After that prehole renews the token by itself, and tells you when you have to sign in again.

## Give it to an agent

```bash
prehole exec reports -- claude "What changed in this week's report? Use curl. The PREHOLE_ variables say where, and how to sign in."
```

`exec` opens the proxy, sets those three variables for that one command, and says afterwards what it did. The
credentials are good for this local port only.

A write is refused before it leaves your machine, and the agent is told why:

```json
{"error": "denied_by_prehole", "message": "read-only mode does not allow DELETE", "rule": "read_only"}
```

[AI agents](ai-agents.md) has more: rules by path, watching live, and what this does not protect against.

## Use it from anything else

Run `prehole` in one terminal and point another at it:

=== "bash, zsh"

    ```bash
    eval "$(prehole env reports)"
    curl -u "$PREHOLE_USER:$PREHOLE_PASSWORD" "$PREHOLE_URL/reports/weekly"
    ```

=== "PowerShell"

    ```powershell
    prehole env reports | Out-String | Invoke-Expression
    curl.exe -u "${env:PREHOLE_USER}:${env:PREHOLE_PASSWORD}" "$env:PREHOLE_URL/reports/weekly"
    ```

A tool that reads its own variables gets those too. Add them in *settings*, *variables for tools*, or with
[`client.env`](../reference/configuration.md#client):

```bash
prehole set reports 'client.env.REPORTS_API={url}'
```

The *connect* tab shows all of it, ready to copy.

![The connect tab, with variables and commands to copy](../assets/shots/connect.png){ .shot }

## The client at your identity provider

Ask whoever runs it for a client with these settings:

| Setting | Value |
| --- | --- |
| Client ID | `prehole` |
| Type | public (no secret), sometimes called *native* or *desktop* |
| Flow | authorization code, with PKCE (`S256`) |
| Redirect URI | `http://127.0.0.1:7734/callback` |

It holds no secret, and it can only send people back to their own machine. In Keycloak that is *client authentication*
off and *standard flow* only.

Another client ID, more scopes or an audience? Use `--client-id` and `--scope`, or *settings*, *sign-in*
([every option](../reference/configuration.md#oauth)). A service without a person signs in with a client secret:
`oauth.flow` is `client_credentials`.

## Give it to your team

Once it works, everyone else can skip this page. [Share the proxy](sharing.md): a link holds all of it except your
sign-in.

## When it does not work

| What you see | What to do |
| --- | --- |
| `invalid redirect_uri`, or a page like it | The redirect URI at the provider must be exactly `http://127.0.0.1:7734/callback` |
| Signed in, but the API answers `401` | The token may be meant for another API. Set `oauth.audience`, or add the scope that API asks for |
| `403` from the API | You are signed in, but the API does not let your account do that |
| `403` with `denied_by_prehole` | A rule of yours. `prehole test reports DELETE /reports/7` says which |
| The browser is on another machine | Paste the address it ends on into prehole |
