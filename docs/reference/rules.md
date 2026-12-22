# Rules

A rule is an optional list of methods, and a path pattern:

```text
/reports/**                 any method, everything under /reports, and /reports itself
GET /users/*                GET (and HEAD) on one level below /users
POST,PUT /drafts/**         two methods
WS /events                  a websocket
re:/v[12]/items/\d+         a regular expression for the whole path
```

`*` matches within one part of the path, `**` across parts, and `?` one character. Paths are the
ones the tool uses, so without the backend's base path.

## Which one wins

1. A matching **deny** rule refuses the request, whatever else you wrote.
2. **Read-only** refuses everything except `GET`, `HEAD` and `OPTIONS`.
3. If there are **allow** rules, one of them must match.

`read_only_allow` lists exceptions to the second step, for APIs that read with `POST` (searches,
GraphQL, Prefect) and for websockets, which can carry writes and so are refused by default:

```toml
[policy]
read_only = true
read_only_allow = ["POST /api/*/filter", "WS /api/events/out"]
```

## Trying them

```console
$ prehole test prefect DELETE /api/flow_runs/42
⊘ refused: read-only mode does not allow DELETE
```

The *Rules* tab in the terminal UI does this while you type. And on any request in the traffic list,
++a++ or ++x++ writes the rule for you.

## Hard to dodge

Rules are matched on the path the backend will see. Requests that try to look like one path and
reach another are refused outright (`400`): dot segments, encoded slashes, backslashes, control
characters. Deny rules ignore case, doubled slashes, trailing slashes and `;parameters`, because
some backends do. A header that would change the method (`X-HTTP-Method-Override`) is refused when
there are rules to protect.
