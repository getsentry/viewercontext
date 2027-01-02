# /// script
# requires-python = ">=3.13"
# # The oldest release that any service runs. Bump it once they have all moved on.
# dependencies = ["sentry-viewercontext==0.2.0"]
# ///
"""Check the fixtures against the published release that services run today.

Old and new versions exchange contexts during a deploy. Both test suites run every `valid` case
against this repo's code, so checking the cases here covers Python and Rust.
"""

from __future__ import annotations

import json
from importlib.metadata import version
from pathlib import Path

from sentry_viewercontext import Actor, ActorType, SuperuserAccess, ViewerContext

CONTEXTS = Path(__file__).resolve().parent.parent / "fixtures" / "contexts.json"
# Names from the errors below that are safe to break. Say why next to each one.
ALLOWED: frozenset[str] = frozenset()


def parts(actor: dict[str, object], **rest: object) -> set[str]:
    return {*rest, *(f"actor.{key}" for key in actor), f"actor.type={actor['type']}"}


def main() -> None:
    release = version("sentry-viewercontext")
    errors = []

    covered: set[str] = set()
    for case in json.loads(CONTEXTS.read_text())["valid"]:
        covered |= parts(**case["wire"])
        try:
            ViewerContext.deserialize(case["wire"])
        except ValueError as e:
            if case["name"] not in ALLOWED:
                errors.append(
                    f"{case['name']}: services on {release} reject this context ({e}). Don't send "
                    "it until every service runs a release that reads it. If this change only "
                    "adds reading, add the name to ALLOWED."
                )

    sent: set[str] = set()
    for actor_type in ActorType:
        actor = Actor(actor_type, 1, 1, SuperuserAccess(1))
        ctx = ViewerContext(actor, 1, 1, organization_is_early_adopter=True)
        sent |= parts(**ctx.serialize())
    errors += [
        f"{part}: services on {release} still send this, but no `valid` case has it. Removing it "
        "breaks mixed-version deploys. Keep supporting it until every service, queued message and "
        "stored record that has it is gone, then add the name to ALLOWED."
        for part in sorted(sent - covered - ALLOWED)
    ]

    if errors:
        raise SystemExit("\n".join(errors))


if __name__ == "__main__":
    main()
