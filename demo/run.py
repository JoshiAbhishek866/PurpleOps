"""
Five attempts at fixing one bug, and what the proof says about each.

  python -m demo.run
"""
from __future__ import annotations

import json
from pathlib import Path

from demo.shop import running
from src.proof.case import load_case
from src.proof.report import build_evidence, render_html
from src.proof.runner import judge, observe
from src.utils.scope_enforcer import ScopeEnforcer

ATTEMPTS = [
    ("Ticket marked done, nothing deployed", "vulnerable", None),
    ("Only the reported endpoint patched", "one-endpoint", None),
    ("Firewall blocks every quote mark", "vulnerable", "block-quotes"),
    ("Firewall blocks this attack pattern", "vulnerable", "block-or"),
    ("Query fixed properly in the code", "fixed", None),
]


def main(out: str = "proofs/demo") -> list:
    case = load_case(Path(__file__).with_name("case.yaml"))
    scope = ScopeEnforcer(["127.0.0.1"])
    opts = {"scope": scope, "repeat": 2, "delay": 0}
    folder = Path(out)
    folder.mkdir(parents=True, exist_ok=True)

    with running("vulnerable") as url:
        before = observe(case, url, **opts)

    results = []
    for n, (label, code, waf) in enumerate(ATTEMPTS, 1):
        with running(code, waf) as url, running(code) as origin_url:
            after = observe(case, url, **opts)
            origin = observe(case, origin_url, **opts) if waf else None
        result = judge(case, before, after, origin)
        doc = build_evidence(case, before, after, origin, result)
        (folder / f"attempt-{n}.html").write_text(render_html(doc), encoding="utf-8")
        (folder / f"attempt-{n}.json").write_text(json.dumps(doc, indent=2), encoding="utf-8")
        print(f"{n}. {label:<40} {result['verdict']:<13} {result['reasons'][0] if result['reasons'] else result['meaning']}")
        results.append(result["verdict"])
    print(f"\nReports are in {folder}")
    return results


if __name__ == "__main__":
    main()
