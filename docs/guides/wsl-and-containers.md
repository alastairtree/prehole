# Running prehole on Windows with WSL and containers

Your tools may live in WSL or a dev container while your browser lives in Windows. Prehole can run on
either side. What changes is the address the other side uses.

**Run prehole on Windows.** The sign-in opens in the browser you already use, credentials are kept in one
place, and WSL and containers can both reach it. The rest of this page assumes that;
[the other way round](#prehole-inside-wsl) works too.

## Which address?

With prehole on Windows, and a proxy on port 7735:

| The tool runs in | It connects to | In prehole |
| --- | --- | --- |
| Windows | `127.0.0.1` | nothing to change |
| WSL, [mirrored network](#wsl-with-a-mirrored-network) | `127.0.0.1` | nothing to change |
| WSL, [NAT network](#wsl-with-a-nat-network) (the default) | the Windows host's address | *other machines* on |
| A container in [Docker Desktop](#dev-containers) | `host.docker.internal` | nothing to change |

Not sure which network WSL has? Ask it:

```bash
wslinfo --networking-mode
```

## WSL with a mirrored network

This is the easy one, and worth switching to. WSL shares the Windows network, so `127.0.0.1` means the
same machine on both sides, and prehole stays closed to everyone else.

It needs Windows 11 22H2 or later. Put this in `%UserProfile%\.wslconfig` (make the file if there is
none):

```ini
[wsl2]
networkingMode=mirrored
```

Restart WSL from PowerShell. This stops every running distribution:

```powershell
wsl --shutdown
```

Then, in WSL, let the Windows prehole set up your shell:

```bash
eval "$(prehole.exe env github --shell bash)"
gh api "$GITHUB_API_URL/user"
```

`prehole.exe` is the one installed on Windows: WSL can run Windows programs. Nothing needs installing
in WSL. Instead of running it you can also copy the lines from the *connect* tab, with ++o++ on
*bash / zsh*: on Windows it says `prehole.exe` there.

`prehole.exe exec` runs the command on the Windows side, with what is installed there. For a tool
installed in WSL, set up the shell with `prehole.exe env` as above.

!!! note
    Use `127.0.0.1` rather than `::1`: a mirrored network does not carry the IPv6 localhost address.

## WSL with a NAT network

By default WSL is a small machine of its own behind Windows. Its `127.0.0.1` is itself, so prehole has
to listen for other machines, and tools use the address Windows has on that network.

**1. Let other machines connect.** In prehole: *settings*, *other machines*. Or:

```powershell
prehole set github listen.external=true
```

Tools still need the proxy's local credentials, so leave those on. Prehole warns you when they are off.

**2. Open the Windows firewall, for WSL only.** In PowerShell as administrator:

```powershell
New-NetFirewallRule -DisplayName "prehole for WSL" -Direction Inbound -Action Allow -Protocol TCP -LocalPort 7735 -InterfaceAlias "vEthernet (WSL*"
```

Windows may also ask whether Python may accept connections. You can say no: the rule above is enough,
and it does not let in the rest of your network.

**3. Point your shell at it.** WSL's default route is the Windows host:

```bash
winhost=$(ip route show | grep -i default | awk '{ print $3}')
eval "$(prehole.exe env github --shell bash --host "$winhost")"
gh api "$GITHUB_API_URL/user"
```

The address can change when Windows restarts, so look it up each time, as above, rather than saving it.

## Dev containers

With Docker Desktop, containers reach the machine they run on as `host.docker.internal`. Prehole knows
that name, so it accepts it without *other machines* being on.

Write the variables to a file, on Windows, in the project's folder:

```powershell
prehole env github --shell docker --host host.docker.internal | Set-Content -Encoding ascii .devcontainer/prehole.env
```

Use the file in `.devcontainer/devcontainer.json`, and rebuild the container:

```json
{
  "image": "mcr.microsoft.com/devcontainers/base:ubuntu",
  "runArgs": ["--env-file", ".devcontainer/prehole.env"]
}
```

Everything in the container now has them:

```bash
gh api "$GITHUB_API_URL/user"
```

!!! warning "Keep `prehole.env` out of git"
    It holds the local credentials of the proxy. They only work on your machine, and `g` in the *connect*
    tab replaces them, but they are still credentials.

For a container started by hand it is the same file:

```powershell
docker run --rm -it --env-file .devcontainer/prehole.env curlimages/curl sh
```

### Docker without Docker Desktop

Docker Engine on Linux does not define `host.docker.internal`. Add it when the container starts:

```bash
docker run --add-host=host.docker.internal:host-gateway --env-file prehole.env ...
```

In `devcontainer.json`, add `"--add-host=host.docker.internal:host-gateway"` to `runArgs`. That name
then means the machine Docker runs on, reached over Docker's network and not its loopback, so prehole
there needs *other machines* on.

When Docker Engine runs *inside* WSL and prehole on Windows, `host-gateway` is WSL and not Windows. Give
it the address of Windows instead: `--add-host=host.docker.internal:$winhost`, with `winhost` from
[above](#wsl-with-a-nat-network).

## Prehole inside WSL

Install it in WSL as on any Linux. Tools in the same distribution use `127.0.0.1`.

Windows programs reach it on `localhost`, on both kinds of network: WSL forwards ports from Windows by
default (`localhostForwarding` in `.wslconfig`). To set up a PowerShell window:

```powershell
wsl -- bash -lc 'prehole env github --shell powershell --host localhost' | Out-String | Invoke-Expression
```

The sign-in needs a browser. If WSL cannot open one, copy the address from the sign-in window into the
browser on Windows. It comes back to port 7734 on `localhost`, which reaches WSL the same way. If it
does not arrive, paste the address the browser ended up at into prehole.

## When it does not work

| You see | It means |
| --- | --- |
| `connection refused` | Nothing listens on that address. On a NAT network: is *other machines* on, and is it the host's address and not `127.0.0.1`? |
| It hangs, then times out | The Windows firewall. See step 2 [above](#wsl-with-a-nat-network) |
| `401` from prehole | It arrived, without the right local credentials. Run the `prehole env` line again |
| `421` from prehole | It arrived under a name prehole does not take for this machine. Turn *other machines* on. Or the tool has this proxy as its `HTTP_PROXY` and asked it for another server |
| `prehole.exe: command not found` | Windows programs are not on WSL's `PATH`. `%UserProfile%\.local\bin\prehole.exe` is where uv puts it |

Microsoft's page on
[accessing network applications with WSL](https://learn.microsoft.com/en-us/windows/wsl/networking) has
the details, the Hyper-V firewall included.
