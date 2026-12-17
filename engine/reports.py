"""Emit one SARIF finding per denied scenario, with specific failed or missing gates."""

from typing import Any

from engine.policy import RULES


def sarif(decisions: list[dict[str, Any]]) -> dict[str, Any]:
    rules = [
        {"id": k, "name": v[0], "shortDescription": {"text": v[2]}, "properties": {"weight": v[1]}}
        for k, v in RULES.items()
    ]
    findings = []
    for case in decisions:
        if case["decision"] != "deny":
            continue
        failed = next((r for r, value in case["rules"].items() if value == "failed"), None)
        first = failed or (
            "R5" if case["code"] == "status_unavailable" else next(iter(case["rules"]))
        )
        findings.append(
            {
                "ruleId": first,
                "level": "warning",
                "message": {"text": f"{case['id']} · {case['code']} · {RULES[first][2]}"},
                "properties": {"gates": case["rules"], "risk": case["risk"]},
            }
        )
    return {
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "Taskbound", "rules": rules}}, "results": findings}],
    }
