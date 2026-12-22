import gzip
import time
import zlib

import pytest

from prehole.engine.rewrite import MASK, Decoder, Masker, UrlRewriter, is_rewritable, is_text

LOCAL = "http://127.0.0.1:7735"
api = UrlRewriter("https://api.example.com", LOCAL)
based = UrlRewriter("https://api.example.com/v1", LOCAL)


def run(stream, *chunks):
    return b"".join([stream.feed(c) for c in chunks]) + stream.flush()


def check_splits(make, document: bytes):
    """Every way of cutting the document gives the one-shot result."""
    expected = run(make(), document)
    for size in range(1, len(document) + 1):
        chunks = [document[i : i + size] for i in range(0, len(document), size)]
        assert run(make(), *chunks) == expected, size
    for cut in range(len(document) + 1):
        assert run(make(), document[:cut], document[cut:]) == expected, cut
    return expected


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("https://api.example.com", LOCAL),
        ("https://api.example.com/", f"{LOCAL}/"),
        ("HTTPS://API.Example.COM/x?a=1", f"{LOCAL}/x?a=1"),
        ("https://api.example.com:443/x", f"{LOCAL}/x"),
        ("https://api.example.com?q", f"{LOCAL}?q"),
        ('"https://api.example.com"', f'"{LOCAL}"'),
        ("<https://api.example.com>; rel=next", f"<{LOCAL}>; rel=next"),
        ("see https://api.example.com, then", f"see {LOCAL}, then"),
        ("wss://api.example.com/s", "ws://127.0.0.1:7735/s"),
        (r"https:\/\/api.example.com\/x", r"http:\/\/127.0.0.1:7735\/x"),
        (r"\nhttps://api.example.com/x", rf"\n{LOCAL}/x"),
        ("?u=https://api.example.com", f"?u={LOCAL}"),
    ],
)
def test_rewrites(before, after):
    assert api.text(before) == after


@pytest.mark.parametrize(
    "value",
    [
        "https://api.example.com.evil.org/x",
        "https://api.example.community",
        "https://api.example.com-x",
        "https://api.example.com:8443/x",
        "https://api.example.com:4430",
        "https://api.example.com@evil.org/",
        "https://api.example.com:443@evil.org/",
        "https://api.example.com:pw@evil.org/",
        "https://api.example.com;x=1@evil.org/",
        "https://api.example.com!$&()*+,;=@evil.org/",
        "https://user@api.example.com/",
        "http://api.example.com/",
        "ws://api.example.com/",
        "//api.example.com/",
        "https://other.com/",
        "",
        "h",
    ],
)
def test_left_alone(value):
    assert api.text(value) == value
    check_splits(api.stream, value.encode())


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("https://api.example.com/v1", LOCAL),
        ("https://api.example.com/v1/", f"{LOCAL}/"),
        ("https://api.example.com:443/v1?x", f"{LOCAL}?x"),
        ('"https://api.example.com/v1"', f'"{LOCAL}"'),
        ("wss://api.example.com/v1/s", "ws://127.0.0.1:7735/s"),
        (r"https:\/\/api.example.com\/v1\/a", r"http:\/\/127.0.0.1:7735\/a"),
    ],
)
def test_base_path(before, after):
    assert based.text(before) == after


@pytest.mark.parametrize(
    "value",
    [
        "https://api.example.com/v10",
        "https://api.example.com/v1.2",
        "https://api.example.com/v1-beta",
        "https://api.example.com/V1",
        "https://api.example.com/v2/x",
        "https://api.example.com/",
        "https://api.example.com",
    ],
)
def test_outside_base_path(value):
    assert based.text(value) == value
    check_splits(based.stream, value.encode())


def test_explicit_ports_and_other_origins():
    custom = UrlRewriter("http://localhost:4200/api", "https://127.0.0.1:9")
    assert custom.text("http://localhost:4200/api/x") == "https://127.0.0.1:9/x"
    assert custom.text("ws://localhost:4200/api") == "wss://127.0.0.1:9"
    assert custom.text("http://localhost/api") == "http://localhost/api"
    assert UrlRewriter("http://a.b:80", LOCAL).text("http://a.b/x") == f"{LOCAL}/x"
    assert UrlRewriter("http://[::1]:5/", LOCAL).text("http://[::1]:5/x") == f"{LOCAL}/x"


def test_every_split():
    document = (
        b'{"a":"https://api.example.com/v1/x","b":"wss://API.example.com:443/v1",'
        rb'"c":"https:\/\/api.example.com\/v1\/y","d":"https://api.example.com/v10",'
        b'"e":"https://api.example.com@evil.org/","f":"hhttps://api.example.com/v1"} '
        b"https://api.example.com/v1"
    )
    for rewriter in (api, based):
        check_splits(rewriter.stream, document)
    check_splits(api.stream, b"https://api.example.com,https://api.example.com;a@b https://x")
    check_splits(api.stream, b"https://api.example.com," + b"a" * 300 + b"@z")
    for char in b"!$&'()*+,;=]{}|`^\0\"<> \n\\/?#:.-@a":
        check_splits(
            api.stream, b"https://api.example.com%cab@x https://api.example.com%c." % (char, char)
        )


def test_emits_without_waiting():
    stream = api.stream()
    assert stream.feed(b"data: hello\n\n") == b"data: hello\n\n"
    assert stream.feed(b'{"u":"https://api.example.com/') == f'{{"u":"{LOCAL}/'.encode()
    assert stream.feed(b"data") == b"data"
    assert stream.feed(b" https://api.exam") == b" "
    assert stream.feed(b"ple.com") == b""  # the next byte decides
    assert stream.feed(b"\n") == f"{LOCAL}\n".encode()
    assert stream.feed(b"https://other") == b"https://other"


def test_url_at_end_of_stream():
    stream = based.stream()
    assert stream.feed(b"https://api.example.com/v1") == b""
    assert stream.flush() == LOCAL.encode()


SECRET = "s3cret/token+value"


def test_masker():
    masker = Masker([SECRET, "short", "abcdefgh", "abcdefghij"])
    assert masker
    assert not Masker(["short", ""])
    assert Masker([]).text("anything") == "anything"
    assert masker.text(f"Bearer {SECRET}!") == f"Bearer {MASK}!"
    assert masker.text("short abcdefghij") == f"short {MASK}"
    assert masker.text(r"s3cret\/token+value") == MASK
    assert SECRET not in repr(masker)
    document = f"x {SECRET} abcdefgh abcdefghi abcdefghij s3cret/tok {SECRET}".encode()
    result = check_splits(masker.stream, document)
    assert SECRET.encode() not in result
    check_splits(Masker(["aaaaaaaa", "xaaaaaaaay"]).stream, b"xaaaaaaaaaaaaaaaaaaz xaaaaaaaay")


def test_masker_emits_without_waiting():
    stream = Masker([SECRET]).stream()
    assert stream.feed(b"data: x\n\n") == b"data: x\n\n"
    assert stream.feed(b"is s3cr") == b"i" + b"s "
    assert stream.feed(b"ub") == b"s3crub"


@pytest.mark.parametrize(
    "rewriter", [api, based, Masker([SECRET, "x" * 2000])], ids=["api", "based", "masker"]
)
def test_speed(rewriter):
    line = b'{"id": 12345, "url": "https://api.example.com/v1/x", "note": "what: http shows"}\n'
    other = b'{"id": 12345, "tags": ["hello", "world"], "state": {"ok": true, "n": null}}\n'
    body = (line + other * 20) * (20_000_000 // (len(line) + 20 * len(other)))
    started = time.perf_counter()
    stream = rewriter.stream()
    for i in range(0, len(body), 65536):
        stream.feed(body[i : i + 65536])
    stream.flush()
    assert time.perf_counter() - started < 2


PLAIN = b"hello https://api.example.com " * 100
RAW = zlib.compressobj(wbits=-15)


@pytest.mark.parametrize(
    ("encoding", "data", "plain"),
    [
        ("gzip", gzip.compress(PLAIN, mtime=0), PLAIN),
        (
            "x-gzip",
            gzip.compress(PLAIN, mtime=0) + gzip.compress(b"more", mtime=0) + b"\0\0",
            PLAIN + b"more",
        ),
        ("deflate", zlib.compress(PLAIN), PLAIN),
        ("Deflate", RAW.compress(PLAIN) + RAW.flush(), PLAIN),
        ("identity", PLAIN, PLAIN),
        (None, PLAIN, PLAIN),
        ("gzip", b"", b""),
    ],
)
def test_decoder(encoding, data, plain):
    for size in (1, 7, len(data) or 1):
        decoder = Decoder.for_encoding(encoding)
        assert decoder is not None
        assert run(decoder, *(data[i : i + size] for i in range(0, len(data), size))) == plain


@pytest.mark.parametrize(
    ("encoding", "data"),
    [
        ("gzip", b"not gzip at all"),
        ("gzip", gzip.compress(PLAIN, mtime=0)[:-4]),
        ("gzip", gzip.compress(PLAIN, mtime=0) + b"junk"),
        ("deflate", b"x"),
        ("deflate", zlib.compress(PLAIN) + b"junk"),
    ],
)
def test_decoder_corrupt(encoding, data):
    decoder = Decoder.for_encoding(encoding)
    assert decoder is not None
    with pytest.raises(ValueError, match="data"):
        run(decoder, data)


@pytest.mark.parametrize("encoding", ["br", "zstd", "br, gzip"])
def test_unknown_encodings(encoding):
    assert Decoder.for_encoding(encoding) is None


def test_content_types():
    for kind in ("application/json; charset=utf-8", "application/hal+JSON", "application/x-ndjson"):
        assert is_rewritable(kind)
        assert is_text(kind)
    for kind in ("text/html", "text/event-stream", "application/xml", "image/svg+xml"):
        assert is_text(kind)
        assert not is_rewritable(kind)
    for kind in ("image/png", "application/octet-stream", ""):
        assert not is_text(kind)
        assert not is_rewritable(kind)


@pytest.mark.parametrize(
    "echo",
    [
        SECRET,
        SECRET.replace("+", "\\u002B").replace("3", "\\u0033"),
        SECRET.replace("+", "%2b").replace("/", "%2F"),
        SECRET.replace("+", "&#43;").replace("/", "&#x2F;"),
        SECRET.replace("/", "\\/"),
        "".join(f"\\u{ord(c):04x}" for c in SECRET),
        "".join(f"%{ord(c):02X}" for c in SECRET),
    ],
)
def test_masker_sees_through_escapes(echo):
    masker = Masker([SECRET])
    document = f'{{"a": "{echo}", "b": "50% & \\n s3cr"}}'.encode()
    result = check_splits(masker.stream, document)
    assert result == f'{{"a": "{MASK}", "b": "50% & \\n s3cr"}}'.encode()


def test_masking_a_long_token_full_of_escapes_is_quick():
    token = "eyJ" + "abcDEF123_-" * 180
    masker = Masker([token, f"Bearer {token}"])
    line = b'{"e": "eyJ% & \\n e%20 &amp; \\u0041"}\n'
    body = line * (4_000_000 // len(line))
    started = time.perf_counter()
    stream = masker.stream()
    for i in range(0, len(body), 65536):
        stream.feed(body[i : i + 65536])
    stream.flush()
    assert time.perf_counter() - started < 4


def test_decoder_pieces_are_bounded_through_layers():
    data = gzip.compress(gzip.compress(b"\0" * 20_000_000))
    decoder = Decoder.for_encoding("identity, gzip, gzip")
    assert decoder is not None
    sizes = [len(piece) for piece in decoder.pieces(data)]
    assert max(sizes) <= 65536
    assert sum(sizes) == 20_000_000
    assert decoder.flush() == b""
