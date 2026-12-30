"""
PurpleOps: prove that a security fix really worked.

  purpleops demo                                      see it work, nothing leaves your machine
  purpleops import burp-export.xml                    make draft findings from Burp
  purpleops capture findings --target https://...     before the fix (already live? --from burp-export.xml)
  purpleops verify  findings --target https://...     after the fix, writes the report
  purpleops check   proofs                            check that evidence was not changed

Exit codes: 0 all proven, 1 a problem was found, 2 inconclusive or not tested, 3 could not run.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

from purpleops import __version__, audit
from purpleops.case import CaseError
from purpleops.evidence import DEFAULT_KEY, SigningKeyError, create_key
from purpleops.importers import import_file
from purpleops.scope import ScopeError
from purpleops.verdict import INCONCLUSIVE, NOT_TESTED, PROVEN
from purpleops.waf_logs import good_traffic_from_waf_logs


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="purpleops", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True, metavar="command")

    p = sub.add_parser("demo", help="retest one bug through five attempted fixes, on your machine only")
    p.add_argument("--out", default="purpleops-demo")

    p = sub.add_parser("import", help="make draft findings from a Burp export or a raw HTTP request")
    p.add_argument("source", help="Burp XML file, or a text file with one HTTP request")
    p.add_argument("--out", default="findings")

    for name, text in (("capture", "record how the target behaves BEFORE the fix"),
                       ("verify", "test again AFTER the fix and write the report")):
        p = sub.add_parser(name, help=text)
        p.add_argument("findings", help="a finding file, or a folder of them")
        p.add_argument("--target", default="", required=name == "verify", help="base address; its host must be in ALLOWED_TARGETS")
        p.add_argument("--out", default="proofs", help="folder for evidence and reports (default: proofs)")
        p.add_argument("--repeat", type=int, default=3, help="times to send each request (default: 3)")
        p.add_argument("--delay", type=float, default=0.1, help="seconds between requests (default: 0.1)")
        p.add_argument("--timeout", type=float, default=10, help="seconds to wait for an answer (default: 10)")
        p.add_argument("--allow-writes", action="store_true", help="permit POST, PUT, PATCH and DELETE")
        p.add_argument("--insecure", action="store_true", help="accept invalid certificates; noted in the report")
        if name == "capture":
            p.add_argument("--from", dest="source", type=Path, metavar="EXPORT",
                           help="the fix is already live: use the answers saved in this Burp export, and send nothing")
            p.add_argument("--force", action="store_true", help="replace an earlier capture")
        else:
            p.add_argument("--origin", default="", help="address of the application behind the firewall")
            p.add_argument("--origin-host", default="", metavar="NAME",
                           help="site name to ask the origin for (default: the one in --target)")
            p.add_argument("--env", default="", choices=["production", "staging", "test"], help="where this runs; printed in the report")
            p.add_argument("--only", default="", metavar="ID", help="retest one finding")

    p = sub.add_parser("check", help="check that evidence was not changed")
    p.add_argument("path", help="an evidence file, or the whole proofs folder")
    p.add_argument("--public-key", default="", help="the auditor's .pub file")

    p = sub.add_parser("keygen", help="make a key to sign your evidence with")
    p.add_argument("--path", type=Path, default=DEFAULT_KEY)

    p = sub.add_parser("waf-logs", help="build good_traffic from AWS WAF logs (one JSON object per line)")
    p.add_argument("logs")
    p.add_argument("--limit", type=int, default=25)
    return ap


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):  # older Windows consoles cannot print every character
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    args = _parser().parse_args(argv)
    try:
        return globals()["_" + args.cmd.replace("-", "_")](args)
    except (CaseError, ScopeError, SigningKeyError, OSError) as exc:
        print(f"Could not run: {exc}", file=sys.stderr)
        return 3


def _demo(args) -> int:
    from purpleops.demo.run import main as run_demo
    run_demo(args.out)
    return 0


def _import(args) -> int:
    r = import_file(Path(args.source), Path(args.out))
    for f in r["files"]:
        print(f"Draft: {f}")
    for title, why in r["skipped"]:
        print(f"Skipped: {title or 'untitled'} ({why})")
    if r["variables"]:
        print("\nLogin values were left out of the drafts. Set these before you capture:")
        for name, header, host in r["variables"]:
            print(f"  {name}  ({header} header, {host or 'host not stated'})")
    if r["files"]:
        print("\nNext: open each draft and replace every FILL_ME_IN.")
        if r["answers"]:
            print(f"If the fix is already live, use the saved answers: purpleops capture {args.out} --from {args.source}")
    return 0 if r["files"] else 2


def _options(args) -> dict:
    return {"repeat": args.repeat, "delay": args.delay, "timeout": args.timeout,
            "allow_writes": args.allow_writes, "verify_tls": not args.insecure}


def _capture(args) -> int:
    if bool(args.target) == bool(args.source):
        raise CaseError("give either --target, to test now, or --from, to use a Burp export")
    results = audit.capture(audit.load_findings(args.findings), args.target, Path(args.out), source=args.source,
                            force=args.force, **_options(args))
    for fid, ok, message in results:
        print(f"{'ok ' if ok else '!! '} {fid}: {message}")
    good = sum(ok for _, ok, _ in results)
    after = " Now run verify." if args.source else " Deploy the fixes, then run verify."
    print(f"\n{good} of {len(results)} captured." + (after if good else ""))
    return 0 if good == len(results) else 2


def _verify(args) -> int:
    doc = audit.verify(audit.load_findings(args.findings), args.target, Path(args.out), origin=args.origin,
                       origin_host=args.origin_host, environment=args.env, engagement=audit.load_engagement(args.findings), only=args.only, **_options(args))
    rows = doc["evidence"]["findings"]
    for r in rows:
        print(f"{r['verdict']:<13} {r['id']}: {r['title']}")
        for reason in r["result"]["reasons"] or [r["result"]["meaning"]]:
            print(f"{'':<13} - {reason}")
    verdicts = {r["verdict"] for r in rows}
    print(f"\n{sum(r['verdict'] == PROVEN for r in rows)} of {len(rows)} proven. Report: {Path(args.out) / 'closure.html'}")
    if "signature" not in doc["seal"]:
        print("The evidence is not signed. Run 'purpleops keygen' once to sign from now on.")
    if verdicts - {PROVEN, INCONCLUSIVE, NOT_TESTED}:
        return 1
    return 0 if verdicts == {PROVEN} else 2


def _check(args) -> int:
    key = Path(args.public_key).read_text(encoding="ascii") if args.public_key else ""
    results = audit.check_path(args.path, key)
    for name, ok, message in results:
        print(f"{'ok ' if ok else '!! '} {name}: {message}")
    return 0 if all(ok for _, ok, _ in results) else 1


def _keygen(args) -> int:
    print(f"Fingerprint: {create_key(args.path)}")
    print(f"Private key: {args.path}  (keep this secret and backed up)")
    print(f"Public key:  {args.path.with_suffix('.pub')}  (give this to your clients)")
    if args.path != DEFAULT_KEY:
        print(f"To use it, set PURPLEOPS_SIGNING_KEY={args.path}")
    return 0


def _waf_logs(args) -> int:
    with open(args.logs, encoding="utf-8") as fh:
        found = good_traffic_from_waf_logs(fh, args.limit)
    print(yaml.safe_dump({"good_traffic": found}, sort_keys=False, allow_unicode=True))
    return 0 if found else 2


if __name__ == "__main__":
    sys.exit(main())
