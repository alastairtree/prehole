"""Read-only mode and GraphQL: a wrong yes would let a write through."""

from __future__ import annotations

import gzip
import json
import random

import pytest
from multidict import CIMultiDict, CIMultiDictProxy

from prehole.engine.graphql import _LARGEST, json_only, only_reads
from prehole.engine.policy import PolicyEngine, Rule
from prehole.profile import Policy

READS = [
    "{ viewer { login } }",
    "query { a }",
    "query Name { a }",
    "query($owner: String!, $n: [Int!] = [1, 2], $f: F = {a: {b: 1.5e3}}) { r(o: $owner) { id } }",
    "query Q @dir(a: {b: 1}) @other { a }",
    "query mutation { mutation subscription }",  # names, not operations
    "{a} {b}",
    "fragment F on T @d { a } query { ...F }",
    '{ a(s: "mutation { x }", t: "\\" } mutation {") }',
    "# mutation { x }\n{ a }\r\n# mutation",
    'query { a(s: "é 漢字 \\u00e9") } # é',
    "{ a { ... on T { b } } }",
    '{ a(e: "") }',
]
WRITES = [
    # block strings, even harmless ones: servers do not agree on where these end
    '{ a(s: """text""") }',
    'query Q{a(x:["""\\"""""" """])} mutation M{evil} #"""])}',
    'query Q{a(x:[""""\\"""])} mutation M{evil} #"""])}',
    'query Q{a(x:["""k"])} mutation M{evil} #"""])}',
    '# """\n{ a }',
    "",
    "   # nothing\n",
    "mutation { a }",
    "mutation M($x: Int) { a(x: $x) }",
    "subscription { a }",
    "query { a } mutation { b }",
    "{ a } subscription S { b }",
    "fragment F on T { a }",  # asks nothing
    "fragment on on T { a } { a }",
    "type T { a: Int }",
    "{ a",
    "{ a ) }",
    "{ a } }",
    "query Q R { a }",
    "query Q(a) ) { a }",
    "{ a } junk",
    '"a description" { a }',
    "query { a } 1mutation { b }",
    "{ a(x: 1mutation) }",
    "{ a(x: 1.) }",
    "{ a .. }",
    "{ a ~ }",
    "{ a \\ }",
    "é { a }",
    '{ a(s: "unterminated) }',
    '{ a(s: "two\nlines") }',
    '{ a(s: "\\q") }',
    '{ a(s: """open) }',
    # where one lexer could see a mutation that another reads as comment or string
    "{ a } # x\r mutation { b }",
    '# x\r""" \n{ a } mutation { b } """ { c }',
    "{ a } # x\u2028mutation { b }",
    '{ a(s: "\u2029") }',
    "{ a } #\x00 mutation { b }",
    "{ a } #\x0c",
    "\ufeff{ a }",
    '{ a(s: """x"""") }',
    '{ a(s: """x\\\\""") mutation """) }',
    '{ a(s: """a\\n""") }',
    '{ a(s: "\ud800") }',
]


def body(query: object, **more: object) -> bytes:
    return json.dumps({"query": query, **more}).encode()


@pytest.mark.parametrize("document", READS)
def test_queries_only_read(document):
    assert only_reads(body(document))
    assert only_reads(body(document, variables={"a": 1}, operationName=None, extensions={}))


@pytest.mark.parametrize("document", WRITES)
def test_anything_else_does_not(document):
    assert not only_reads(body(document))
    assert not only_reads(json.dumps([{"query": "{a}"}, {"query": document}]).encode())


@pytest.mark.parametrize(
    "sent",
    [
        b"",
        b"{",
        b"null",
        b'"{a}"',
        b"[]",
        b"[[]]",
        b"{}",
        b'{"query": 1}',
        b'{"query": ["{a}"]}',
        b'{"query": "{a}", "query": "mutation{b}"}',
        b'{"query": "mutation{b}", "query": "{a}"}',
        b'{"query": "{a}", "variables": {"v": 1, "v": 2}}',
        b'{"query": "{a}", "Query": "mutation{b}"}',  # Go matches keys whatever their case
        b'{"query": "{a}", "QUERY": "mutation{b}"}',
        b'{"query": "{a}", "id": "stored"}',
        b'{"query": "{a}", "extensions": {"persistedQuery": {"sha256Hash": "x"}}}',
        b'{"query": "{a}", "variables": "x"}',
        b'{"query": "{a}", "operationName": 1}',
        b'{"query": "{a}", "variables": {"n": NaN}}',
        b'{"extensions": {}}',
        b'\xef\xbb\xbf{"query": "{a}"}',
        '{"query": "{a}"}'.encode("utf-16"),
        b'{"query": "{a(s: \\"\xff\\")}"}',
        b'{"query": "{a}"} {"query": "mutation{b}"}',
        b'{"query": "{a}", "variables": {"a": ' + b"[" * 100_000 + b"]" * 100_000 + b"}}",
        body("{ a }" + " " * _LARGEST),
    ],
)
def test_bodies_that_are_not_plainly_a_query(sent):
    assert not only_reads(sent)


def test_the_depth_allowed_is_the_same_on_every_python():
    def nested(depth: int, inside: bytes = b"") -> bytes:
        # two levels are the request and its variables
        lists = b"[" * (depth - 2) + inside + b"]" * (depth - 2)
        return b'{"query": "{a}", "variables": {"v": ' + lists + b"}}"

    assert only_reads(nested(100)) and not only_reads(nested(101))
    assert only_reads(nested(100, b'"\\"' + b"[{" * 500 + b'"'))  # brackets in a string are text


def test_the_operation_asked_for_is_one_of_the_queries():
    both = "query A { a } query B { b }"
    assert only_reads(body(both, operationName="B")) and only_reads(body("{ a }", operationName=""))
    assert not only_reads(body(both, operationName="C"))
    assert not only_reads(body("fragment C on T { a } { a }", operationName="C"))


def test_a_batch_of_queries():
    assert only_reads(b'[{"query": "{a}"}, {"query": "query { b }"}]')


@pytest.mark.parametrize(
    ("headers", "ok"),
    [
        ([("Content-Type", "application/json")], True),
        ([("content-type", "Application/JSON; charset=UTF-8")], True),
        ([("Content-Type", "application/json"), ("Connection", "keep-alive")], True),
        ([], False),
        ([("Content-Type", "text/plain")], False),
        ([("Content-Type", "application/graphql")], False),
        ([("Content-Type", "application/json; charset=utf-7")], False),
        ([("Content-Type", "application/json"), ("Content-Type", "text/plain")], False),
        ([("Content-Type", "application/json"), ("Content-Encoding", "gzip")], False),
        ([("Content-Type", "application/json"), ("Content-Encoding", "identity")], False),
        ([("Content-Type", "application/json"), ("Connection", "content-type")], False),
    ],
)
def test_headers(headers, ok):
    assert json_only(CIMultiDictProxy(CIMultiDict(headers))) is ok


@pytest.mark.parametrize("name", ["Content_Type", "content_encoding", "Transfer_Encoding"])
def test_a_header_some_servers_take_for_another(name):
    # WSGI knows both spellings by one name, and some servers let the last one win
    sent = CIMultiDict({"Content-Type": "application/json", name: "x", "X_Mine": "fine"})
    assert not json_only(CIMultiDictProxy(sent))
    del sent[name]
    assert json_only(CIMultiDictProxy(sent))


def test_graphql_is_a_kind_of_rule_and_not_a_method():
    for more in ({}, {"read_only": True, "read_only_allow": ["GRAPHQL /graphql"]}):
        decision = PolicyEngine(Policy(**more)).decide("GRAPHQL", "/graphql", {})
        assert not decision.allowed and not decision.graphql


def test_fuzz_never_passes_a_mutation_and_never_fails():
    pieces = [
        "query", "mutation", "subscription", "fragment", "on", "Q", "a", "{", "}", "(", ")",
        "[", "]", ":", "@", "$", "!", "=", "|", "&", "...", "1", '"', '"""', "\\", "#", " ", "\n",
        "\r", ",",
    ]  # fmt: skip
    dice = random.Random(7)
    passed = 0
    for _ in range(20_000):
        junk = "".join(
            dice.choice(pieces) + dice.choice(["", " "]) for _ in range(dice.randint(0, 14))
        )
        passed += only_reads(body(junk))  # and nothing raises
        # whatever goes before or after, a mutation written as a definition of its own is refused,
        # unless the junk has turned it into a comment or the inside of a string
        for document in (junk + "\nmutation { w }", "mutation { w }\n" + junk):
            # (after `query`, `@` or `on` the word is a name: a query or a type called mutation)
            named = junk.rstrip(" ,\r\n").endswith(("query", "@", "on")) and document.startswith(
                junk
            )
            if not (named or any(mark in junk for mark in ('"', "#"))):
                assert not only_reads(body(document)), document
        assert not only_reads(body("mutation { w }\n" + junk)), junk
    assert passed  # the dice do find some valid queries
    for _ in range(2000):
        assert only_reads(dice.randbytes(dice.randint(0, 40))) is False


def test_graphql_is_a_rule_for_read_only_allow_alone():
    Policy(read_only_allow=["GRAPHQL /graphql"])
    for name in ("allow", "deny"):
        with pytest.raises(ValueError, match="only in read_only_allow"):
            Policy(**{name: ["GRAPHQL /graphql"]})
    with pytest.raises(ValueError, match="cannot share"):
        Policy(read_only_allow=["POST,GRAPHQL /graphql"])
    with pytest.raises(ValueError, match="only in read_only_allow"):
        Rule.parse("GRAPHQL /x")


def test_the_policy_never_says_yes_by_itself():
    policy = Policy(read_only=True, read_only_allow=["GRAPHQL /graphql"])
    decide = PolicyEngine(policy).decide
    said = decide("POST", "/graphql", {})
    assert said.graphql and not said.allowed
    for method, path in [
        ("PUT", "/graphql"),
        ("POST", "/other"),
        ("POST", "/graphql;x=1"),
        ("POST", "//graphql"),
        ("POST", "/graph%71l"),
        ("WS", "/graphql"),
    ]:
        said = decide(method, path, {})
        assert not said.allowed and not said.graphql, (method, path)
    assert decide("POST", "/graphql", {"X-HTTP-Method-Override": "DELETE"}).graphql is False
    # the deny and allow lists see an ordinary POST
    for extra in ({"deny": ["POST /graphql"]}, {"allow": ["GET /**"]}):
        engine = PolicyEngine(Policy(read_only=True, read_only_allow=["GRAPHQL /graphql"], **extra))
        assert not engine.decide("POST", "/graphql", {}).graphql
    # an ordinary rule for the same path lets everything through, as it always did
    both = Policy(read_only=True, read_only_allow=["GRAPHQL /graphql", "POST /graphql"])
    assert PolicyEngine(both).decide("POST", "/graphql", {}).allowed
    assert (
        PolicyEngine(Policy(read_only_allow=["GRAPHQL /graphql"]))
        .decide("POST", "/graphql", {})
        .allowed
    )


ON = {"read_only": True, "read_only_allow": ["GRAPHQL /graphql"]}
JSON = {"Content-Type": "application/json; charset=utf-8"}


async def test_the_exact_bytes_of_a_query_reach_the_backend(start_proxy, client, backend):
    proxy = await start_proxy(local_auth={"mode": "none"}, policy=ON)
    sent = b'{ "query" : "query { a }",\n "variables": {"x": "\\u00e9"} }'
    for data, extra in [(sent, {}), (sent, {"Expect": "100-continue"})]:
        async with client.post(proxy.url + "/graphql", data=data, headers=JSON | extra) as answer:
            assert answer.status == 200
        assert backend.seen[-1]["body"] == sent.decode("latin-1")

    async def pieces():
        yield sent[:9]
        yield sent[9:]

    async with client.post(proxy.url + "/graphql", data=pieces(), headers=JSON) as answer:
        assert answer.status == 200
    assert backend.seen[-1]["body"] == sent.decode("latin-1")


async def test_writes_never_reach_the_backend(start_proxy, client, backend):
    proxy = await start_proxy(local_auth={"mode": "none"}, policy=ON)
    query = body("{ a }")
    long = body("{ a }" + " " * _LARGEST)

    async def endless():
        for start in range(0, len(long), 65536):
            yield long[start : start + 65536]

    attempts = [
        ("/graphql", body("mutation { a }"), JSON),
        ("/graphql?query=mutation%7Ba%7D", query, JSON),
        ("/graphql", query, {"Content-Type": "application/x-www-form-urlencoded"}),
        ("/graphql", gzip.compress(query), JSON | {"Content-Encoding": "gzip"}),
        ("/graphql", b"", JSON),
        ("/graphql", long, JSON),
        ("/graphql", endless(), JSON),
    ]
    for path, data, headers in attempts:
        url = proxy.url + path
        async with client.post(url, data=data, headers=headers) as answer:
            said = await answer.json()
            assert answer.status == 403, path
            assert said["message"] == (
                "read-only mode allows GraphQL queries here, and this is not one"
            )
    assert backend.seen == []


async def test_a_query_is_sent_again_whole_after_a_401(start_proxy, client, backend):
    from aiohttp import web
    from test_server import Tokens

    seen: list[bytes] = []

    async def once(request: web.Request) -> web.Response:
        seen.append(await request.read())
        return web.json_response({}, status=401 if len(seen) == 1 else 200)

    backend.routes["/graphql"] = once
    proxy = await start_proxy(Tokens(), local_auth={"mode": "none"}, policy=ON)
    sent = body("{ a }")
    async with client.post(proxy.url + "/graphql", data=sent, headers=JSON) as answer:
        assert answer.status == 200
    assert seen == [sent, sent]
