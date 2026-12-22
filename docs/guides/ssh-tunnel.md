# Send requests from another machine

Some APIs only answer from inside a network, or only on a server's own `localhost`. Prehole can make
its requests from a machine you reach with `ssh`: your tool still talks to a local port, and the
request leaves from the far end. Nothing needs installing over there.

```text
your tool ──> prehole on your machine ══ ssh ══> server ──> the API
```

![Requests going through a machine called bastion to an API only it can reach](../assets/shots/tunnel.png)

## Quick start

In the terminal UI, press ++n++ for a new proxy. On *Where is it?*, give the address as the server
sees it (`http://localhost:8080` is the server's own port 8080), then ++tab++ to *reached from* and type
`me@server`, or paste the whole `ssh` command you already use. Everything else is as usual.

On the command line:

```sh
prehole add http://localhost:8080 --via me@server
```

For a proxy you already have, fill in **send from another machine** under *settings* (++5++), or run
`prehole set NAME tunnel.via=me@server`.

Signing in to the server works as with `ssh`: your `~/.ssh/config`, agent and keys are used. If a
password, a passphrase or a one-time code is needed, you are asked. Prehole connects by itself
whenever the proxy is open, and reconnects when the connection drops.

In a proxy's lane, the machine's name sits in the hole: `── (◉ server) ──`. When the tunnel is not
open, the card and the top of the proxy's screen say why, in full. ++shift+t++ tries again: it asks
for what is missing, or shows everything the attempt said.

A question waits while you are typing in a field. If you go to another screen instead of answering,
that is "not now".

## A tunnel you already have

If you keep a tunnel open yourself:

```sh
ssh -D 1080 me@server
```

point prehole at it with `socks5://127.0.0.1:1080`. Keep it on `127.0.0.1`: a SOCKS proxy asks for
no password, so anyone who can reach it can use it.

## Jump hosts

To go through another machine first, as with `ssh -J`, put it in **jump through**, or paste
`ssh -J gateway me@server`. Several are separated by commas. A whole command pasted into **send
from** replaces the key and jump rows too; a plain `me@server` leaves them as they are. A `ProxyJump` in `~/.ssh/config`
works without anything here.

## Host keys

![The question about a machine prehole has not met](../assets/shots/tunnel-key.png)

The first time you connect to a machine, prehole shows its key's fingerprint. Compare it with what
the machine's owner gives you, or run `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the
machine (the dialog names the file for its kind of key). Accepted keys are kept in
`~/.prehole/known_hosts`; machines your own `ssh` already knows are not asked about. A key that has
**changed** is always refused: find out why before you remove the old line.

## What the other side sees

- The request arrives from the server's address, and names are looked up there.
- To an `https` backend, TLS runs from your machine to the backend: the server carries it but
  cannot read it. Plain `http` can be read on the server.
- The server logs your ssh sign-in. Prehole asks it only to open connections: no shell, no command,
  no agent or X11 forwarding, and no listening port on your machine.
- Sign-in to single sign-on happens in your own browser. If token requests only work from the
  server, turn on **sign-in too**.

## Trouble

| It says | What to do |
| --- | --- |
| `tunnel needs you` | Press ++shift+t++, or run `prehole tunnel NAME`, and answer |
| `no ssh key accepted` | `ssh-add` your key, or name it in **ssh key**; check the user name |
| `THE HOST KEY HAS CHANGED` | Ask why. Then remove the line it names and press ++shift+t++ |
| `server cannot connect to localhost:8080` (also in the new-proxy wizard) | The tunnel works; nothing listens there on the server |
| `does not allow forwarding` | The server has `AllowTcpForwarding no`: its owner must allow it |
| `retrying: cannot connect to server` | Check the name, the port and your network; `ssh me@server` shows more |
| A tool gets `502` with `tunnel_down` | The tunnel was not up: the card and the request say why |
| `password needed (the saved one is for ...)` | The password was saved for another machine: type the new one |
| `refused on ..., so not sent again` | Mend the password or key, then ++shift+t++ or `prehole tunnel NAME` |
| `no answer in time` | The server stopped waiting. Press ++shift+t++ when you are there to answer |
| A `502` takes half a minute | Requests wait for the tunnel up to `backend.connect_timeout`: lower it |
| `~/.ssh/config cannot be used: ... Match` | prehole cannot read that kind of `Match`: take it out, or set the key in **ssh key** |
| Windows: all stands still while the ssh agent asks you to approve | Approve it, or use a key file |
| A `CertificateFile` in the ssh config is not used | Put the certificate beside the key, as `KEY-cert.pub` |
| A short host name is not found | `CanonicalizeHostname` is not applied: give the full name |
