# Changelog

## 0.4.1

- Get a request or response out of the terminal, however large. On a request, `c` copies a body,
  `C` copies headers and body, and `s` saves a body to a file. ← and → choose the side.
- Copying now uses the system's clipboard (Windows, WSL, macOS, Wayland or X11), so large texts
  arrive whole. Over ssh the terminal is asked, as before, and prehole says when it may refuse.
- Up to 8 MB of each body is kept in memory instead of 64 KB, within 64 MB for all of them beyond
  the first 64 KB of each. A body that was cut, or whose
  connection broke, says so.
- A large response to a read can be sent again and saved whole, straight to a file.
- JSON is indented whatever its size, also when only the start of it was kept. Numbers show as they were sent.
- On the *bytes* screen, ← and → (or `tab`) change side, and `s` now saves.

## 0.4.0

- Send a proxy's requests from another machine, over ssh or through a SOCKS proxy you already run:
  `prehole add http://localhost:8080 --via me@server`. See
  [the guide](https://alastairtree.github.io/prehole/guides/ssh-tunnel/).
- In the terminal: an optional *reached from* box in the new-proxy wizard, a *send from another
  machine* group in the settings with a test, questions for host keys, passwords and codes, and the
  far machine's name in the proxy's hole. `T` tries a tunnel again.
- `prehole tunnel NAME` connects, asks what must be asked and checks that the backend answers.
- The arrow keys go everywhere inside a proxy: ← and → through its tabs, ↓ into a page and ↑ back out. Whatever has the
  focus shows it, from the moment a screen opens.
- `space` opens or shuts the proxy on every page about it, not on the surface only. On *rules*, `r` now switches read-only.
- *connect* has its choices side by side, the tool on the left and the shell on the right, for the arrow keys or a click. `enter`
  copies a box.
- PowerShell comes first on Windows and last elsewhere, where looking at it no longer makes it the shell *connect* starts with.
- Delete a proxy from any of its pages: `delete` or `backspace`, or the button at the end of its settings. The button says
  what it does.
- An address in a notice links to all of it, also where it wraps.
- *An API behind single sign-on* comes second in the list of what to connect to, and `prehole add` says what the
  identity provider needs when it found one.
- New guides: [An API behind single sign-on](https://alastairtree.github.io/prehole/guides/single-sign-on/) and
  [Share a proxy](https://alastairtree.github.io/prehole/guides/sharing/).
- In *settings*, why a value was not saved no longer disappears when the one before it was.
- In *settings*, one label is lit: that of the setting in use.
- Quitting, or climbing, while a question is just opening no longer ends in an error.

## 0.3.0

Now on PyPI: `uv tool install prehole`.

- The *connect* tab shows the variables and commands for a recipe's own tool (`gh`, `prefect`, `claude`, ...) or for plain
  `curl`, in the shell you choose: PowerShell, bash / zsh, fish or `.env`. The line that sets up a whole shell is there too.
- The whole `gh` CLI works through `prehole exec`, also in read-only mode: a GraphQL request passes there only when all it does is
  read. The rule for it, `GRAPHQL /graphql`, works for any GraphQL API.
- When every proxy is shut, so is the hole.
- The level indicator says what it is, and opens a map of where you are. Breadcrumbs can be clicked.
- *Backend credentials* and *backend sign-in* say what they are for, and how they differ from the local ones.
- Every setting leads to its place in the docs, and every place in the docs says where the setting is in the terminal.
- Clear a proxy's logs from the traffic tab, or with `prehole logs NAME --clear`.
- Full colour in WSL, and a hole drawn for 256 colours where there are no more than that.
- `prehole` answers at once when it starts.
- Guides for [Windows, WSL and dev containers](https://alastairtree.github.io/prehole/guides/wsl-and-containers/) and for
  [GitHub, OpenAI and Anthropic](https://alastairtree.github.io/prehole/guides/tools/).
- `prehole env --host` and `--shell docker`, for tools on the other side of WSL or in a container.
- A long backend address in *settings* is no longer hidden by a scroll bar.
- Shutting a proxy that serves https no longer fails when a connection has just closed.
- Field notes are now the prehole exploration guide.
- An imported profile can no longer set a variable to an address that is not the proxy's own.
- Variables from a recipe are no longer copied into the profile, so they keep up with prehole.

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
