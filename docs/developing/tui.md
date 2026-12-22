# Terminal UI design

One idea, used everywhere: **a request is something that falls down a hole**. You stand at the
surface and see the holes. You dig into one to see its traffic, then into one request, then its
bytes. Each screen shows less than it knows, and one key goes deeper.

## Look

- Colours only from `prehole.style`. Amber is the accent (focus, the rim, keys). Teal is reading and
  good news, violet is writing, rose is refused or broken, gold is "look at this soon", muted is
  everything secondary. Never colour alone: a glyph or a word says the same.
- Background `BG` everywhere, `PANEL` for raised things, `BAR` for the header and key bar, borders `RIM`, focused border `AMBER`,
  always `round`. One blank column inside a border. No other border styles.
- Words are lower case, short and calm: `open`, `shut`, `signed in`, `read-only`. Titles are the
  friendly name. No exclamation marks.
- Colours: `tui/terminal.py` asks for full colour (`COLORTERM=truecolor`) before Textual is
  imported, where the terminal is known to have it but does not say (Windows Terminal, WSL, ...);
  `PREHOLE_COLORS=truecolor|256|16` overrides it. A terminal with 256 colours gets the hole's own
  dithered ramp (`hole.py`) and greys for the dark colours (`xterm.py`). Every colour picked there
  must survive Rich's rounding, which a test checks.
- Motion: the hole, the lanes, a sparkline. Nothing else moves. `m` stops all of it, as do
  `PREHOLE_MOTION=0` and `NO_COLOR`-style terminals (`TEXTUAL_ANIMATIONS=none`). Idle motion is
  slow; no traffic, no work beyond the hole's own timer.
- The top line of every screen is the same `DepthBar`:
  `◉ prehole   surface ▸ Prefect ▸ #1042          3 open · 1 shut   ▽ 2 levels deep`
  On the surface there is nothing to name, so it is `◉ prehole` alone and `▽ surface level`. A
  click on a name (or `prehole`) climbs there, a click on the level indicator opens "where am i";
  both light up under the mouse. From 30 rows up there is a blank line under it.
- The bottom line is always the same `KeyBar`: the keys for what is focused, no more than fit in 80
  columns, amber key + muted word, `? more` last (not while a text field has the focus, where `?` types). A click on a
  key does what the key does; a range like `1-5` is muted and is not a button. Everything else is
  in `?` and the command palette (`ctrl+p`).
- Climbing (a crumb, "where am i", or `esc` from a level that can hold something typed) goes
  through `PreholeApp.climb_to`, which lets the field being edited save, and asks before losing
  what cannot be saved. Answering no puts the focus back where it was.
- A dialog taken off the screen before it was answered (its proxy is removed, or the person digs
  elsewhere) is answered with `None`, which means no: `PreholeApp.pop_screen` sees to it, so
  nothing waits for ever.
- Pages are opened only by `PreholeApp.show_page` and `browse` (also used by the sign-in dialog):
  the browser runs apart, so what it prints stays off the screen; text browsers are refused; where
  nothing can open it, the address is copied and shown.
- `q` and `ctrl+q` first take the focus off the field being edited, so that it saves; if something
  cannot be saved, they ask before leaving (again `ctrl+q` leaves). A tab, or a screen, may offer
  `save_pending()`, returning the problem or `None`. The wizard does, once something was filled in.
- Text from outside (names, addresses, errors) is drawn through `clean()` and never read as
  markup.

## Screens

**Surface** (home). Left (32 columns, hidden under 100 columns wide): the `Hole`, every request
of every proxy drops in, method coloured; under it today's totals and one quiet line (a tip, or
one of a few dry jokes). Right: a scrolling list of `ProxyCard`s, 4 lines plus border:

```text
╭ ◉ Prefect ─────────────────────────────────────────────────── ⊘ read-only ─╮
│ 127.0.0.1:7735 ╌╌╌╌•●╌╌╌╌╌╌╌╌╌(◉)╌╌╌╌╌╌╌●•╌╌╌╌ platform.example.org/pipelines │
│ ▁▁▂▃▁▁▅▇▃▁▁▂▁  GET 128  POST 42  DELETE 1  ⊘ 2 refused               34 ms │
│ ● signed in as ada · renews in 4m                                             │
╰──────────────────────────────────────────────────────────────────────────────╯
```

With proxies but none open (an error counts as not open) the hole shuts: the swirl stops and goes
dark, the lip turns rose and a board slides across it, like a no-entry sign (`Hole.set_closed`,
0.6 s each way; at once when motion is off or it has not been seen yet). The tip reads
`all shut` / `space opens one`; when no shut one can simply be opened it says `e changes a taken
port` or `space tries again` instead, and a card with a taken port offers `e`, not `space`. Under the tip, and on first start, `docs ↗` (key `D`, anywhere)
opens the guides in a browser and shows their address (copied where there is no browser).

A shut proxy is dimmed to two lines. A proxy that needs a person (sign-in, port in use, broken
file) says what to do and which key does it. Read-only is a filled violet-free badge in teal, and
the whole card border title carries `⊘`. Writes allowed is not badged.

Keys: `enter` dig in, `space` open/shut, `n` new, `l` sign in (or, when a key is missing, go and
give it; not shown when there is neither), `c` connect (copy env), `r`
read-only on/off, `T` try the tunnel (it takes `r`'s place in the key bar while one is stuck), `d` duplicate, `e` edit settings, `s` share, `delete` or
`backspace` delete (asks: "fill in GitHub's hole?", and the button says "delete GitHub proxy").

**First start** (no profiles): the big hole fades in, one sentence of what prehole is for, and
`enter` starts the wizard. No empty tables, ever.

**Wizard** (new proxy): one question per step, the hole on the left getting deeper each step (the
hole is hidden under 110 columns). `q` does not quit here; `esc` goes back.
1 what is it (recipes as a list with a one-line blurb; typing a URL works right here, and typing
`import` picks importing), 2 address
(probed live while you wait: "Found single sign-on: Keycloak, realm platform", a self-signed
certificate is offered as a toggle, off by default), 3 credentials if it needs any (password
field), 4 leash: *let everything through* / *read-only* / *I'll write rules*, 5 done: name, port,
and `enter` opens it. Sensible defaults everywhere, so `enter` all the way through works.

**Dig** (one proxy): its card's lane stays on top. Tabs `1`-`5`:
- *Traffic*: live table (time, method, path, status, ms, size, note), newest at the bottom, follows
  until you move up; `f` follows again. `/` filters with plain words: `post 5xx refused flow_runs`.
  `h` picks another day from the logs. `X` clears them: it asks first, saying how much goes,
  and empties the files, the table and the counters. Header line: per-method counts, statuses, p50/p95,
  and at its right end a muted `clear X` that does the same on a click.
- *Connect*: two choosers, the tool or plain curl (`t`, only for a recipe with a tool) and the
  shell (`o`: bash / zsh, fish, `.env`, PowerShell; PowerShell first on Windows; the choice is kept in
  `ui.json`, but for PowerShell away from Windows, which lasts for the run). Then boxes that copy when
  focused (`enter`) or clicked: that view's variables (`c`), the line that sets them all (`s`), a command to run then
  (`r`) and one through `prehole exec` (`e`); for `.env` the variables only. Below, what the local
  credentials are for; `v` shows the password, `g` makes new ones.
  Nothing is offered that cannot work, and a gold line says why: a recipe's variables need one way
  of signing in (read from their `{key}`, `{user}` and `{password}`), so behind another only curl is
  shown; a shut proxy with port 0 has no address yet, so only the `exec` line is. Curl lines name
  prehole's own certificate with `--cacert`. When prehole runs on Windows and a Unix shell is chosen
  (WSL, Git Bash), lines say `prehole.exe`, a muted line links to the WSL guide, and there is no
  curl `exec` line, as it needs `sh` on Windows.
- *Backend sign-in* (OAuth) or *backend credentials* (headers): a line saying these go on every
  request to the backend and never reach a tool; then who, since when, a bar of the token's remaining
  life, when the session must end, `l` sign in, `u` refresh now, `o` sign out.
- *Rules*: read-only switch (`r`), allow and deny lists to edit, and a "try it" line: type
  `DELETE /api/x`, see the verdict and the rule while typing.
- *Settings*: everything else, grouped, plain-language labels, each with one line of help. Saved
  and applied as you leave a field; errors in place. Tables (added headers, variables for tools)
  are a three-line box with one entry per line; entries left alone keep their exact value. A value a
  box cannot show (a line break, a control or hidden character) disables it, and the help line says
  where to edit the file. Each group names its table in the file and has
  `docs ↗`; the bottom right corner names the file key of the setting you are on, and `k` (`f1`
  while typing) or a click opens it in `docs/reference/configuration.md`, where every setting has
  an anchor and its label here (`tests/test_docs.py` holds the two together).

**Keys inside a proxy** (`tui/stops.py`, `Dig`): the page itself (`primary()`) takes the focus when a
tab opens, shown by an amber tab (`at-tabs`), unless something in it is worth starting on: a row of
traffic, the first box of *connect*. `left`/`right` change tabs, or move between things side by side in a page, but do nothing on a lone switch
or list, which would be too easily left by mistake;
in the traffic table that is from any row, as `up`
and `down` go through the requests. Elsewhere `down` goes line by line through the focus chain and `up` goes back, ending at the tabs. A control
that has its own use for an arrow keeps it until its edge (`Lines`, `Segments`); a `Select` opens with `enter` (`Pick`).
`space` opens or shuts the proxy on every screen that has a `slug`, except where a switch, a list or a
field takes it (`takes_space`). Anything that can have the focus must show that it has it.

**Tunnels** (`tui/tunnel.py`): a proxy that sends from another machine has that machine in its
hole, `╌╌(◉ bastion)╌╌`: amber open, gold connecting or retrying (`✕`), rose when it needs a person.
Until it is open the track beyond the hole is blank. A SOCKS tunnel is `socks:1080`, as the machine
beyond it is unknown. The card's third line and the dig's header say why, wrapped over as many lines
as it takes: a reason is never cut off. `T` tries again, which asks again; if the attempt fails with
nothing to ask, a small dialog shows all of it. Questions (host key with "not now" focused, password,
passphrase, one-time code) are dialogs over whatever is open, one at a time, gone if the tunnel is;
nothing typed is shown unless the server says it may be. A question is never under another screen:
opening one answers it "not now" (`PreholeApp.push_screen`). It waits while a field is being typed
in (until `enter`, `tab`, `esc` or 1.5 s), and ignores `enter` for its first 0.4 s. The wizard's *where* step has an optional
"reached from" box, taken up on `enter` or on leaving it, never while typing. In settings the group
"send from another machine" takes a pasted ssh command, and shows the state, "test it" and, when
it is stuck, "try again".

**Request** (one exchange): request and response side by side (stacked when narrow): headers,
body pretty printed and highlighted (JSON), timing. Keys: `y` copy as curl (through the proxy,
credentials as variables), `a` allow calls like this, `x` refuse calls like this (both show the
rule they are about to add), `p` again: send it again (asks first unless it is a read), `b` bytes.
`left`/`right` move the focus between the panes (the response has it at first), and `c` copies the
body of that side, `C` its first line, headers and body, `s` saves its body (`tui/takeout.py`). The
key bar leaves out `space` here, for room in 80 columns. A body that was cut says so on the screen,
in the notice and in the dialog, which for a read with a cut response also offers to send it again
and save all of it.

**Bytes**: hex view of the body. The bottom. "Bedrock. It's just bytes from here." `left`/`right`
(or `tab`) change side; `c`, `C` and `s` as above, for the side shown.

**Sign-in dialog**: opens the browser, shows the address (`c` copies) and a field to paste the
callback address when the browser is on another machine. Where no browser can be opened the
address is copied, and it says so. Closes itself when done.

**Where am i** (`w`, a click on the level indicator, or `ctrl+p`): the hole in cross-section, a row
per level, surface, a proxy, a request, bytes. Levels you are at or above have their names and a lit
shaft; those above are buttons (click, or up/down and `enter`); deeper ones say how to get there.

**Prehole exploration guide** (`F`, or `ctrl+p`): twelve small finds, one per feature worth
knowing, shown as `· · ·` and a hint until you have done it, then a little fossil glyph, its name
and what it is for. A find shows one quiet toast. Kept in `~/.prehole/finds.json`. It is the tour,
for people who skip tours.

**Starting**: `prehole` alone never imports the commands (`cli/__init__.py`), writes
`◉ prehole   digging…` to stderr before anything heavy, and wipes it as Textual takes the screen.
Slow imports that the first frame does not need belong inside the function that needs them.

## Rules for code

- Every copy goes through `PreholeApp.copy_to_clipboard`: the system's clipboard first
  (`prehole.clipboard`), in a thread, else OSC 52. A notice says "copied" only of what was taken, or
  is small enough for a terminal to take. A headless app never touches the real clipboard.
- The UI never touches sockets or files itself: `Supervisor`, `Store`, `logs.reader`, `LoginFlow`.
- `tui/app.py` owns the supervisor and forwards bus events to the active screen, coalesced to at
  most 15 refreshes a second. A flood of requests must not make the UI lag or the proxies slow:
  300 requests a second is the test.
- Works at 80×24, looks its best at 120×36. No layout overflow at either.
- Whatever opens gives the focus to something that shows it, and arrows reach every control
  (`tests/test_tui_keys.py`).
- Every action is an `action_*` with a binding and a command palette entry. The palette takes the
  described, shown bindings of the screen and of the focused widget and its parents by itself.
- One level per proxy: digging into one that is open climbs back to it.
- A profile from someone else with control characters or direction marks anywhere is refused by
  `Store.parse_import` (notes may hold newlines and tabs).
- Tests drive the real app with `run_test()` against a real supervisor and backend.
