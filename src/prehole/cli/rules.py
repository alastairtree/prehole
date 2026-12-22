"""What may go through: allow, deny, read-only, test, rules."""

from __future__ import annotations

from typing import TYPE_CHECKING, Annotated

import typer

from prehole import style
from prehole.cli.common import (
    CliError,
    Name,
    UsageError,
    emit,
    open_store,
    pick,
    printable,
    split_name,
    styled,
    table,
)

if TYPE_CHECKING:
    from prehole.profile import Profile

Rules = Annotated[list[str], typer.Argument(metavar="NAME RULE...", help="'DELETE /api/**'")]
Remove = Annotated[bool, typer.Option("--remove", help="Take these rules away.")]


def _looks_like_rule(text: str) -> bool:
    return "/" in text or text.startswith(("*", "re:"))


def _change(kind: str, args: list[str], remove: bool) -> None:
    from prehole.engine.policy import Rule

    ref = None if _looks_like_rule(args[0]) else args[0]
    new = args[1:] if ref is not None else args
    if not new:
        raise UsageError(f"say which rule: prehole {kind} NAME '/path/**'")
    store = open_store()
    slug = pick(store, ref)

    def change(profile: Profile) -> Profile:
        rules: list[str] = list(getattr(profile.policy, kind))
        for rule in new:
            if remove:
                if rule not in rules:
                    raise CliError(f"{slug} has no {kind} rule {rule!r}")
                rules.remove(rule)
                continue
            try:
                Rule.parse(rule)
            except ValueError as error:
                raise CliError(str(error)) from None
            if rule not in rules:
                rules.append(rule)
        setattr(profile.policy, kind, rules)
        return profile

    profile = store.update(slug, change)
    _print(profile)


def _print(profile: Profile) -> None:
    policy = profile.policy
    rows: list[list[str | tuple[str, str]]] = [
        ["read-only", (f"{style.READ_ONLY} on", style.GOLD) if policy.read_only else "off"]
    ]
    rows += [[("deny", style.ROSE), printable(r)] for r in policy.deny]
    rows += [[("allow", style.TEAL), printable(r)] for r in policy.allow]
    if policy.read_only:
        rows += [["still allowed", printable(r)] for r in policy.read_only_allow]
    table(rows)
    if not policy.allow:
        emit("Everything not denied is allowed.")


def allow(args: Rules, remove: Remove = False) -> None:
    """Allow only matching requests (once there is one allow rule)."""
    _change("allow", args, remove)


def deny(args: Rules, remove: Remove = False) -> None:
    """Refuse matching requests; deny always wins."""
    _change("deny", args, remove)


def read_only(
    args: Annotated[list[str], typer.Argument(metavar="NAME on|off")],
) -> None:
    """Let only reads through."""
    ref, (value,) = split_name(args, 1)
    if value not in ("on", "off"):
        raise UsageError("read-only is on or off")
    store = open_store()
    slug = pick(store, ref)

    def change(profile: Profile) -> Profile:
        profile.policy.read_only = value == "on"
        return profile

    store.update(slug, change)
    print(f"Read-only is {value} for {slug}.")


def test(
    args: Annotated[list[str], typer.Argument(metavar="NAME METHOD PATH")],
) -> None:
    """Would a request be let through, and why (exit 0 yes, 1 no)."""
    from prehole.engine.policy import BadPath, PolicyEngine

    ref, (method, path) = split_name(args, 2)
    store = open_store()
    slug = pick(store, ref)
    profile = store.load(slug)
    try:
        engine = PolicyEngine(profile.policy)
    except ValueError as error:
        raise CliError(str(error)) from None
    decision = None
    try:
        decision = engine.decide(method, path.partition("?")[0], {})
        allowed, reason, rule = decision.allowed, decision.reason, decision.rule
    except BadPath as error:
        allowed, reason, rule = False, str(error), ""
    what = f"{method.upper()} {printable(path)}"
    if decision is not None and decision.graphql and "?" not in path:
        # exit 1: a script that asks first must not take "it depends" for yes
        why = "only if it is a GraphQL query: the body decides"
        emit(styled(("depends", style.GOLD), f"  {what}  ({why})"))
        raise typer.Exit(1)
    if allowed:
        why = f"matches {rule}" if rule else "no rule stops it"
        emit(styled(("allowed", style.TEAL), f"  {what}  ({why})"))
        return
    if decision is not None and decision.graphql:
        reason = "a GraphQL query goes in the body, not the URL"
    why = f"{reason}: {rule}" if rule and rule != "read_only" else reason
    emit(styled(("denied", style.ROSE), f"  {what}  ({why})"))
    raise typer.Exit(1)


def rules(name: Name = None) -> None:
    """Show a proxy's rules."""
    store = open_store()
    _print(store.load(pick(store, name)))
