"""Prehole: local API proxies that handle the hard auth so your tools don't have to."""

DOCS_URL = "https://alastairtree.github.io/prehole/"


def __getattr__(name: str) -> str:
    """`__version__`, looked up when it is wanted: reading it slows every start otherwise."""
    if name != "__version__":
        raise AttributeError(f"module 'prehole' has no attribute {name!r}")
    from importlib.metadata import PackageNotFoundError, version

    try:
        found = version("prehole")
    except PackageNotFoundError:  # running from a source tree that was never installed
        found = "0.0.0"
    globals()["__version__"] = found
    return found
