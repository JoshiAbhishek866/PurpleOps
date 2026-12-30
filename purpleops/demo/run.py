"""One bug, five attempts at fixing it, and what each retest says."""
from __future__ import annotations

import shutil
from pathlib import Path
from typing import List

from purpleops import audit
from purpleops.case import CaseError
from purpleops.demo.shop import running
from purpleops.scope import ScopeEnforcer

ATTEMPTS = [
    ("Ticket marked done, nothing deployed", "vulnerable", None),
    ("Only the reported endpoint patched", "one-endpoint", None),
    ("Firewall blocks every quote mark", "vulnerable", "block-quotes"),
    ("Firewall blocks this attack pattern", "vulnerable", "block-or"),
    ("Query fixed properly in the code", "fixed", None),
]
_MARK = ".purpleops-demo"


def main(out: str = "purpleops-demo") -> List[str]:
    folder = Path(out)
    if folder.exists():
        if not (folder / _MARK).exists():
            raise CaseError(f"{folder} exists and was not made by the demo. Pick another folder with --out.")
        shutil.rmtree(folder)
    folder.mkdir(parents=True)
    (folder / _MARK).touch()

    findings = audit.load_findings(Path(__file__).with_name("finding.yaml"))
    opts = {"scope": ScopeEnforcer(["127.0.0.1"]), "repeat": 2, "delay": 0}
    with running("vulnerable") as url:
        audit.capture(findings, url, folder, **opts)

    verdicts = []
    print("One bug, five attempts at fixing it:\n")
    for n, (label, code, waf) in enumerate(ATTEMPTS, 1):
        with running(code, waf) as url, running(code) as behind:
            doc = audit.verify(findings, url, folder, origin=behind if waf else "", environment="test",
                               engagement={"application": "Demo shop", "auditor": "PurpleOps demo"}, **opts)
        row = doc["evidence"]["findings"][0]
        print(f"  {n}. {label:<38} {row['verdict']}")
        print(f"     {(row['result']['reasons'] or [row['result']['meaning']])[0]}")
        verdicts.append(row["verdict"])
    print(f"\nOpen the report: {folder / 'closure.html'}")
    return verdicts
