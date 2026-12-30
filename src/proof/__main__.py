"""
Command line for fix proofs.

  python -m src.proof capture case.yaml --target https://staging.example.com
  ... deploy the fix ...
  python -m src.proof verify  case.yaml --target https://staging.example.com

Exit codes: 0 = PROVEN, 1 = a problem was found, 2 = inconclusive, 3 = could not run.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

from src.proof.case import CaseError, load_case
from src.proof.report import build_evidence, check_evidence, render_html
from src.proof.runner import INCONCLUSIVE, PROVEN, judge, observe
from src.proof.waf_logs import good_traffic_from_waf_logs
from src.utils.scope_enforcer import ScopeError


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m src.proof", description="Prove that a security fix really worked.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, text in (("capture", "record how the target behaves BEFORE the fix"),
                       ("verify", "test again AFTER the fix and write the report")):
        p = sub.add_parser(name, help=text)
        p.add_argument("case")
        p.add_argument("--target", required=True, help="base URL; its host must be in ALLOWED_TARGETS")
        p.add_argument("--out", default="proofs", help="folder for results (default: proofs)")
        p.add_argument("--repeat", type=int, default=3)
        p.add_argument("--allow-writes", action="store_true", help="permit POST, PUT, PATCH and DELETE")
        if name == "verify":
            p.add_argument("--origin", help="address of the application behind the firewall")
    p = sub.add_parser("check", help="check that an evidence file was not changed")
    p.add_argument("evidence")
    p = sub.add_parser("import-waf-logs", help="build good_traffic from AWS WAF logs (one JSON object per line)")
    p.add_argument("logs")
    p.add_argument("--limit", type=int, default=25)
    args = ap.parse_args(argv)

    try:
        if args.cmd == "check":
            ok, message = check_evidence(json.loads(Path(args.evidence).read_text(encoding="utf-8")))
            print(message)
            return 0 if ok else 1
        if args.cmd == "import-waf-logs":
            with open(args.logs, encoding="utf-8") as fh:
                found = good_traffic_from_waf_logs(fh, args.limit)
            print(yaml.safe_dump({"good_traffic": found}, sort_keys=False, allow_unicode=True))
            return 0 if found else 2

        case = load_case(args.case)
        folder = Path(args.out)
        stem = "".join(c if c.isalnum() or c in "-_" else "_" for c in case.id)
        before_file = folder / f"{stem}.before.json"
        opts = {"repeat": args.repeat, "allow_writes": args.allow_writes}

        if args.cmd == "capture":
            before = observe(case, args.target, **opts)
            _write(before_file, json.dumps(before, indent=2, ensure_ascii=False))
            print(f"Saved {before_file}")
            if not before["attack"]["any_match"]:
                print("Warning: the attack did not work, so this cannot prove a fix. Check the case file.")
                return 2
            print("The attack works. Now deploy the fix and run verify.")
            return 0

        if not before_file.exists():
            raise CaseError(f"{before_file} not found. Run 'capture' before the fix is deployed.")
        before = json.loads(before_file.read_text(encoding="utf-8"))
        after = observe(case, args.target, **opts)
        origin = observe(case, args.origin, **opts) if args.origin else None
        result = judge(case, before, after, origin)
        doc = build_evidence(case, before, after, origin, result)
        _write(folder / f"{stem}.evidence.json", json.dumps(doc, indent=2, ensure_ascii=False))
        _write(folder / f"{stem}.report.html", render_html(doc))
        print(f"{result['verdict']}: {result['meaning']}")
        for line in result["reasons"]:
            print(f"  - {line}")
        print(f"Report: {folder / (stem + '.report.html')}")
        return {PROVEN: 0, INCONCLUSIVE: 2}.get(result["verdict"], 1)
    except (CaseError, ScopeError, OSError, ValueError) as exc:
        print(f"Could not run: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
