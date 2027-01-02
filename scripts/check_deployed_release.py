# /// script
# requires-python = ">=3.13"
# # The oldest release that any service runs. Bump it once they have all moved on.
# dependencies = ["sentry-viewercontext==0.2.0"]
# ///
"""Check the fixtures against the published release that services run today.

Old and new versions exchange contexts during a deploy. Both test suites run every fixture against
this repo's code, so a fixture that passes here is one that both sides can read. A type that only
Rust has, without a fixture, is not checked.
"""

from __future__ import annotations

import json
from importlib.metadata import version
from pathlib import Path

from jwt import InvalidTokenError

from sentry_viewercontext import (
    Actor,
    ActorType,
    SuperuserAccess,
    ViewerContext,
    decode_jwt,
    verify_jwt,
)

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
# Names from the errors below that are safe to break, each with the reason.
ALLOWED: dict[str, str] = {}

UNREADABLE = """\
Services on {release} reject these fixtures. Don't send them until every service runs a release that
reads them. If this change only adds reading, add the names to ALLOWED with the reason."""
UNCOVERED = """\
Services on {release} can send these, but no fixture has them in the form that it sends. Dropping
that form breaks mixed-version deploys. Keep supporting it until every service, queued message and
stored record that has it is gone, then add the names to ALLOWED with the reason. If you only added
an optional field, give it its own case."""
STALE = "Nothing fails on these any more. Remove them from ALLOWED."


def parts(actor: dict[str, object], **rest: object) -> set[str]:
    return {*rest, *(f"actor.{key}" for key in actor), f"actor.type={actor['type']}"}


def main() -> None:
    unreadable: dict[str, str] = {}
    # What the release can send, and what the fixtures have in exactly the form it sends.
    sent = {"token"}
    covered: set[str] = set()

    for case in json.loads((FIXTURES / "contexts.json").read_text())["valid"]:
        try:
            ctx = ViewerContext.deserialize(case["wire"])
        except ValueError as e:
            unreadable[case["name"]] = str(e)
            continue
        if ctx.serialize() == case["wire"]:
            covered |= parts(**case["wire"])

    tokens = json.loads((FIXTURES / "tokens.json").read_text())
    keys = [tokens["key"]]
    for case in tokens["cases"]:
        if "context" not in case:
            continue
        try:
            decode_jwt(case["token"], keys=keys)
        except (InvalidTokenError, ValueError) as e:
            unreadable[f"token.{case['name']}"] = str(e)
            continue
        if verify_jwt(case["token"], keys=keys).keys() == {*case["context"], "iat", "exp", "iss"}:
            covered.add("token")

    for actor_type in ActorType:
        actor = Actor(actor_type, 1, 1, SuperuserAccess(1))
        sent |= parts(**ViewerContext(actor, 1, 1, organization_is_early_adopter=True).serialize())

    uncovered = sent - covered
    sections = {
        UNREADABLE: [f"{name}: {e}" for name, e in unreadable.items() if name not in ALLOWED],
        UNCOVERED: sorted(uncovered - ALLOWED.keys()),
        STALE: sorted(ALLOWED.keys() - unreadable.keys() - uncovered),
    }
    release = version("sentry-viewercontext")
    errors = [
        "\n  - ".join([text.format(release=release), *names])
        for text, names in sections.items()
        if names
    ]
    if errors:
        raise SystemExit("\n\n".join(errors))


if __name__ == "__main__":
    main()
