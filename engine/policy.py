"""A gate is mandatory even if its explanatory weight is low."""

from dataclasses import dataclass
from typing import Any

from app.models import AUDIENCE, Context

CATALOG = (
    Context(task="month-end", audience=AUDIENCE, resource="invoice-42", action="read"),
    Context(task="case-note", audience=AUDIENCE, resource="summary-tool", action="call"),
    Context(task="delivery", audience=AUDIENCE, resource="shipment-17", action="ack"),
)
RULES = {
    "R1": ("identity", 20, "Require an approved identity at the pinned key generation."),
    "R2": ("holder", 25, "Require the enrolled key to sign the exact challenge."),
    "R3": ("fresh", 15, "Reject stale grants, challenges and duplicate proofs."),
    "R4": ("context", 20, "Match the approved audience, task, resource, action and scope."),
    "R5": ("live", 20, "Require current authorization from the registry."),
}


def assigned(context: Context, allowed: list[Context]) -> bool:
    return context in CATALOG and context in allowed


@dataclass
class Evidence:
    identity: bool | None = None
    holder: bool | None = None
    fresh: bool | None = None
    context: bool | None = None
    live: bool | None = None

    def explain(self) -> dict[str, Any]:
        gaps = {}
        score = 0
        for rule, (field, weight, _) in RULES.items():
            value = getattr(self, field)
            if value is not True:
                gaps[rule] = "missing" if value is None else "failed"
                score += weight
        return {"decision": "deny" if gaps else "allow", "risk": score, "rules": gaps}

    def permits(self) -> bool:
        return all(getattr(self, field) is True for field, _, _ in RULES.values())
