"""Comparing large texts in a test that may fail."""


def same(one: object, other: object) -> bool:
    """`one == other`, of which pytest draws no picture: of megabytes that takes for ever."""
    return one == other
