# The terminal

```bash
prehole
```

![Requests falling through three proxies](../assets/demo.webp)

One idea runs through it: a request falls down a hole. You start at the surface, where every proxy
is a card. ++enter++ digs deeper: into one proxy, one request, then its bytes. ++esc++ climbs back
up. The top right corner says how deep you are.

Press ++question++ anywhere for the keys that work there, or ++ctrl+p++ to find any action by name.

## The surface

![Four proxies](../assets/shots/surface.png)

Each card reads from left to right as the request travels: your tool's local port, the hole, the
real backend. Dots are live requests, coloured by method. Below that are the last minutes, counts
per method, refusals, and the state of the sign-in.

| Key | |
| --- | --- |
| ++space++ | open or shut the proxy. It takes effect at once |
| ++r++ | read-only on or off. The card says so while it is on |
| ++c++ | copy the settings a tool needs |
| ++l++ | sign in |
| ++n++, ++d++ | new proxy, or a duplicate of this one |
| ++e++, ++s++ | its settings, or a file to share, without secrets |
| ++delete++ | fill the hole in: remove the proxy |

## Traffic

![A live table of requests](../assets/shots/traffic.png)

The table follows new requests until you move up; ++f++ follows again.

++slash++ filters with plain words, in any order:

```text
post 5xx flow_runs
refused
```

++h++ opens an earlier day from the logs. The table works the same way there.

## One request

![Request and response side by side](../assets/shots/request.png)

Credentials are masked here as everywhere. ++y++ copies the call as `curl`, going through the proxy.
++x++ refuses calls like this one from now on, ++a++ allows them, and both show the rule first.
++p++ sends it again. ++b++ shows the bytes.

!!! note
    Bodies are kept for as long as prehole runs. To keep them in the logs, turn on full captures in
    the settings.

## Sign-in

![Token age and what is left of it](../assets/shots/signin.png)

Who you are, how long the token lasts, and when the session ends for good. Prehole renews the token
by itself. ++u++ does it now.

## Rules

![Editing rules and trying one](../assets/shots/rules.png)

Edit the lists, then type a request under *try it* to see what would happen to it, and which rule
decides. [How rules work](../reference/rules.md).

## Settings

![Settings](../assets/shots/settings.png)

Everything in the profile's file, saved and applied as you leave a field.
[What each one does](../reference/configuration.md).

## Less motion

++m++ stops the animation, and `PREHOLE_MOTION=0` starts without it. Prehole fits in 80×24 and
looks its best at 120×36 in a terminal with true colour.

There is more to find. ++shift+f++ shows what you have found so far.
