"""Prehole: local API proxies that handle the hard auth so your tools don't have to."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("prehole")
except PackageNotFoundError:  # running from a source tree that was never installed
    __version__ = "0.0.0"

DOCS_URL = "https://alastairtree.github.io/prehole/"
