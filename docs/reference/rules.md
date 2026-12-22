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
Prefect) and for websockets, which can carry writes and so are refused by default:

```toml
[policy]
read_only = true
read_only_allow = ["POST /api/*/filter", "WS /api/events/out"]
```

## GraphQL

A GraphQL API takes reads and writes alike as a `POST` to one path, so a rule on the method and
path cannot tell them apart. `GRAPHQL` looks inside:

```toml
[policy]
read_only = true
read_only_allow = ["GRAPHQL /graphql"]
```

In read-only mode a `POST` to that path then goes through only if its body holds nothing but
GraphQL **queries**. The GitHub recipe sets this up, so most `gh` commands work read-only.
(A profile made before prehole 0.3.0 does not have the line. The *rules* tab offers to add it.)

It is strict, and refuses whatever it cannot be sure of:

- a `mutation` or `subscription`, alone or beside a query;
- a body that is not plain `application/json` in UTF-8, is compressed, or is over 256 kB;
- a URL with a query string, as some servers read the query from there;
- repeated keys, or keys other than `query`, `variables`, `operationName` and an empty
  `extensions` (so no persisted queries);
- block strings (`"""`) and control characters, which GraphQL servers read in different ways;
- an `operationName` that is not one of the queries.

A batch passes if every item does. `GRAPHQL` works only in `read_only_allow`; the `deny` and
`allow` lists see an ordinary `POST`. An ordinary `POST /graphql` in `read_only_allow` still lets
everything through, mutations too.

## Trying them

```console
$ prehole test prefect DELETE /api/flow_runs/42
⊘ refused: read-only mode does not allow DELETE
```

For a `GRAPHQL` path the answer is `depends`, with exit status 1: only the body can say.

The *Rules* tab in the terminal UI does this while you type. And on any request in the traffic list,
++a++ or ++x++ writes the rule for you.

## Hard to dodge

Rules are matched on the path the backend will see. Requests that try to look like one path and
reach another are refused outright (`400`): dot segments, encoded slashes, backslashes, control
characters. Deny rules ignore case, doubled slashes, trailing slashes and `;parameters`, because
some backends do. A header that would change the method (`X-HTTP-Method-Override`) is refused when
there are rules to protect.
