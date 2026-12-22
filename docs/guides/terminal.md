# The terminal

```bash
prehole
```

![Requests falling through three proxies](../assets/demo.webp)

One idea runs through it: a request falls down a hole. You start at the surface, where every proxy
is a card. ++enter++ digs deeper: into one proxy, one request, then its bytes. ++esc++ climbs back
up. The top right corner says how deep you are: click it, or press ++w++, for a map of the levels. A click on a name
in the top left climbs there. What you typed is saved on the way up, and prehole asks first
if it cannot be.

![A map of the levels](../assets/shots/where.png)

Press ++question++ anywhere for the keys that work there, or ++ctrl+p++ to find any action by name.

## The surface

![Four proxies](../assets/shots/surface.png)

Each card reads from left to right as the request travels: your tool's local port, the hole, the
real backend. Dots are live requests, coloured by method. Below that are the last minutes, counts
per method, refusals, and the state of the sign-in.

When every proxy is shut, a board covers the hole:

![Every proxy is shut](../assets/shots/shut.png)

| Key | |
| --- | --- |
| ++space++ | open or shut the proxy. It takes effect at once |
| ++r++ | read-only on or off. The card says so while it is on |
| ++c++ | copy the settings a tool needs |
| ++l++ | sign in |
| ++n++, ++d++ | new proxy, or a duplicate of this one |
| ++e++ | its settings |
| ++s++ | a link to [share it](sharing.md), without secrets |
| ++delete++ or ++backspace++ | delete the proxy, after asking |
| ++shift+d++ | open these docs |

## Inside a proxy

Five pages, ++1++ to ++5++. The arrow keys go everywhere:

| Key | |
| --- | --- |
| ++left++ ++right++ | the tab beside this one, or what is side by side on the page |
| ++down++ | into the page, then on to the next thing in it |
| ++up++ | back, and in the end to the tabs |
| ++space++ | open or shut this proxy, whichever page you are on |
| ++delete++ or ++backspace++ | delete this proxy, after asking |

In the table of requests, ++up++ and ++down++ go through the requests.

An amber tab means the page as a whole has the focus. In a field, a list or on a switch, keys do what they always do there:
++space++ types a space or flips the switch. ++tab++ works too.

## Traffic

![A live table of requests](../assets/shots/traffic.png)

The table follows new requests until you move up; ++f++ follows again.

++slash++ filters with plain words, in any order:

```text
post 5xx flow_runs
refused
```

++h++ opens an earlier day from the logs. The table works the same way there.

++shift+x++, or a click on *clear*, deletes every log of this proxy and starts its counters again. It says how much goes, and asks.

## Connect

![Variables and commands for the gh CLI](../assets/shots/connect.png)

Everything a tool needs, ready to copy with a key or a click: the variables, one line that sets them all in your shell, a command
to try, and the same in one go with `prehole exec`.

On the left, the recipe's own tool (`gh`, `prefect`, ...) or general `PREHOLE_` variables with `curl`. On the right, the shell:
bash / zsh, fish, a `.env` file or PowerShell, which comes first on Windows. Reach them with ++up++ and choose with ++left++ and
++right++, or press ++t++ and ++o++ from anywhere on the page. ++enter++ copies the box you are on. Prehole on Windows and the shell in WSL? See
[Running prehole on Windows with WSL and containers](wsl-and-containers.md).

## One request

![Request and response side by side](../assets/shots/request.png)

Credentials are masked here as everywhere. ++y++ copies the call as `curl`, going through the proxy.
++x++ refuses calls like this one from now on, ++a++ allows them, and both show the rule first.
++p++ sends it again. ++b++ shows the bytes.

JSON is indented for reading, whatever its size: the screen shows the first 100,000 characters or so. Copies and files are as
the backend sent it.

### Getting it out

++left++ and ++right++ move between the request and the response. For the one you are on:

- ++c++ copies the body: decompressed, exactly as it was sent, not laid out again.
- ++shift+c++ copies it all: the first line, the headers and the body. Masked headers stay masked.
- ++s++ saves the body to a file, binary ones too. It offers a free name in `~/Downloads`, and asks
  before it overwrites anything.

![Saving a response to a file](../assets/shots/save.png)

The bytes screen (++b++) takes ++c++, ++shift+c++ and ++s++ as well.

Copying uses the system's own clipboard, so size is no trouble: that of Windows, also from WSL, or
what `pbcopy`, `wl-copy`, `xclip` or `xsel` reach. Over ssh, and where there is none of these, the terminal
is asked to copy instead. Some terminals refuse large texts or ignore the request: macOS Terminal is
one. Then save it with ++s++, on the machine prehole runs on.

Prehole keeps up to 8 MB of each body in memory. Beyond the first 64 KB of each, all of them
together share 64 MB, and the oldest give theirs up first. When a body was cut, or
broke off half way, the screen, the copy and the save say so. For a read (`GET`, `HEAD`, `OPTIONS`)
the save dialog can then also send the request again and write the whole answer to the file as it
arrives.

Prehole unpacks `gzip` and `deflate`, up to 64 MB. A body with another compression, such as `br`, is
saved as it is, and the file name says so (`report.json.br`).

!!! note
    Bodies are kept for as long as prehole runs. To keep them in the logs, turn on *record bodies*
    in the settings. A line from the access log alone has no body to copy or save.

## Backend sign-in, or backend credentials

![Token age and what is left of it](../assets/shots/signin.png)

Who you are, how long the token lasts, and when the session ends for good. Prehole renews the token
by itself. ++u++ does it now.

For a backend with an API key, the same tab shows which headers carry it, and takes a new value.

## Rules

![Editing rules and trying one](../assets/shots/rules.png)

Edit the lists, then type a request under *try it* to see what would happen to it, and which rule
decides. ++r++ switches read-only, ++t++ jumps to *try it*. [How rules work](../reference/rules.md).

## Settings

![Settings](../assets/shots/settings.png)

Everything in the profile's file, saved and applied as you leave a field.
Each group names its table in the file, and
++k++ opens the [reference](../reference/configuration.md) at the setting you are on.

The last button deletes the proxy: its settings, secrets and sign-in. It asks first, and the logs are kept.

## Motion and colour

++m++ stops the animation, and `PREHOLE_MOTION=0` starts without it. Prehole fits in 80×24 and
looks its best at 120×36.

It uses true colour where the terminal is known to have it, Windows Terminal with WSL included, and 256 colours elsewhere.
Inside tmux and screen it uses 256.
If it guesses wrong, set `PREHOLE_COLORS` to `truecolor`, `256` or `16`.

## The exploration guide

There is more to find. ++shift+f++ opens the *prehole exploration guide*: what you have found so far, and hints for the rest.
