"""A tunnel's questions, asked on the terminal."""

from __future__ import annotations

import asyncio

from prehole.cli.common import note, printable
from prehole.cli.stdin import read_line
from prehole.tunnel import Answer, Kind, Question


async def _read(prompt: str, hidden: bool = False) -> str | None:
    line = await read_line(prompt, hidden=hidden)
    return None if line is None else line if hidden else line.strip()


def _yes(line: str | None) -> bool:
    return (line or "").lower() in ("y", "yes")


async def terminal_asker(question: Question) -> Answer | None:
    """Ask without stopping the proxies; a question that is withdrawn stops reading."""
    try:
        return await _asked(question)
    except asyncio.CancelledError:
        # what is typed from here on shows: say so before someone finishes a password
        note("(no longer asking: do not type the answer)")
        raise


async def _asked(question: Question) -> Answer | None:
    # a server's menu keeps its lines: the last is the question, the rest is read first
    *above, last = question.text.split("\n")
    for line in above:
        note(printable(line))
    text = printable(last)
    if question.kind is Kind.HOST_KEY:
        line = await _read(f"{text} [y/N] ")
        return None if line is None else Answer("yes" if _yes(line) else "no")
    if question.wrong:
        note("That was not accepted.")
    if question.kind is Kind.PROMPT and question.echo:
        value = await _read(f"{printable(question.host)}: {text} ")
    else:
        where = f"{printable(question.host)}: " if question.kind is Kind.PROMPT else ""
        value = await _read(f"{where}{text} (hidden, Enter to skip): ", hidden=True)
    if not value:
        return None
    keep = False
    if question.can_remember:
        choices = "[Y/n]" if question.remembered else "[y/N]"
        said = await _read(f"Keep it in this proxy's secrets? {choices} ")
        keep = said is not None and (_yes(said) or (question.remembered and not said))
    return Answer(value, remember=keep)
