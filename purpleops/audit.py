"""
Runs a whole folder of findings and keeps every retest round.

  proofs/
    APP-014/before.json     how the target behaved before the fix
    APP-014/round-1.json    first retest
    APP-014/round-2.json    second retest, linked to round 1
    closure.html / .json / .csv
"""
from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union
from urllib.parse import urlsplit

from purpleops import __version__
from purpleops.case import Case, CaseError, load_case, read_yaml
from purpleops.evidence import check, load_signing_key, seal
from purpleops.importers import saved_answer
from purpleops.report import render_closure
from purpleops.runner import observe
from purpleops.verdict import MEANING, NOT_TESTED, PROVEN, codes, gaps, judge

ENGAGEMENT_FILE = "engagement.yaml"
ENGAGEMENT_KEYS = ("client", "auditor", "reference", "application")
_SEVERITY = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "informational": 4}


@dataclass
class Finding:
    """A finding file, whether or not it could be loaded."""
    file: Path
    case: Optional[Case] = None
    error: str = ""

    @property
    def id(self) -> str:
        if self.case:
            return self.case.id
        try:  # a draft or broken file: still show the id people know it by
            m = re.search(r"^id:\s*[\"']?([^\"'\r\n#]+)", self.file.read_text(encoding="utf-8-sig"), re.M)
        except (OSError, UnicodeDecodeError):
            m = None
        return m.group(1).strip() if m else self.file.stem

    @property
    def stem(self) -> str:
        return self.case.stem if self.case else re.sub(r"[^\w-]", "_", self.id)


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def load_findings(path: Union[str, Path]) -> List[Finding]:
    """Load one file or every YAML file in a folder. Broken files are kept, so they show up in the report."""
    path = Path(path)
    if path.is_dir():
        files = sorted(f for f in path.iterdir()
                       if f.suffix.lower() in (".yaml", ".yml") and f.name != ENGAGEMENT_FILE)
    elif path.exists():
        files = [path]
    else:
        raise CaseError(f"{path} does not exist")
    if not files:
        raise CaseError(f"no finding files (.yaml) in {path}")
    out: List[Finding] = []
    seen: Dict[str, str] = {}
    for f in files:
        item = Finding(f)
        try:
            item.case = load_case(f)
            other = seen.setdefault(item.case.stem.lower(), f.name)
            if other != f.name:
                item.case, item.error = None, f"{f.name} has the same id as {other}"
        except CaseError as exc:
            item.error = str(exc)
        out.append(item)
    return out


def load_engagement(path: Union[str, Path]) -> Dict[str, str]:
    path = Path(path)
    f = (path if path.is_dir() else path.parent) / ENGAGEMENT_FILE
    if not f.exists():
        return {}
    raw = read_yaml(f)
    return {k: str(raw[k]) for k in ENGAGEMENT_KEYS if raw.get(k)}


def _save(path: Path, doc: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2, ensure_ascii=False), encoding="utf-8")


def _read(path: Path) -> Dict[str, Any]:
    """Read a sealed file and refuse it if it was changed."""
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise CaseError(f"cannot read {path}: {exc}") from exc
    ok, message = check(doc)
    if not ok:
        raise CaseError(f"{path.parent.name}/{path.name}: {message}")
    return doc


def _rounds(folder: Path) -> List[Path]:
    found = [(int(m.group(1)), f) for f in folder.glob("round-*.json") if (m := re.fullmatch(r"round-(\d+)\.json", f.name))]
    return [f for _, f in sorted(found)]


def capture(findings: List[Finding], target: str, out: Path, *, source: Optional[Path] = None, force: bool = False,
            **opts) -> List[Tuple[str, bool, str]]:
    """
    Record behaviour before the fix. Returns (id, attack works, message) for each finding.

    source: a Burp export. Uses the answers saved in it and sends nothing.
    """
    key = load_signing_key()
    results = []
    for f in findings:
        if not f.case:
            results.append((f.id, False, f.error))
            continue
        dest = out / f.stem / "before.json"
        if dest.exists() and not force:
            results.append((f.id, False, "already captured. The first capture is your proof that the attack "
                                         "worked, so it was kept. Use --force to replace it."))
            continue
        try:
            seen = saved_answer(f.case, source) if source else observe(f.case, target, **opts)
        except CaseError as exc:
            results.append((f.id, False, str(exc)))
            continue
        works = seen["attack"]["any_match"]
        if works:
            if dest.exists():
                n = 1 + len(list(dest.parent.glob("before.replaced-*.json")))
                dest.rename(dest.with_name(f"before.replaced-{n}.json"))
            _save(dest, seal(seen, key))
        results.append((f.id, works, _captured(f.case, seen)))
    return results


def _captured(case: Case, seen: Dict[str, Any]) -> str:
    """What the capture shows, including anything that would stand in the way of a proof later."""
    tries = seen["attack"]["tries"]
    if all("error" in t for t in tries):
        return f"no answer from the target, so nothing was saved. {tries[0]['detail'] or tries[0]['error']}"
    if not seen["attack"]["any_match"]:
        more = "Check vulnerable_if." if seen.get("source") else ("Check the finding file and the target. If the fix is already live, "
                                                                   "use the answer in your Burp export: --from EXPORT.xml")
        return f"the attack did not work (it got {codes(seen['attack'])}), so nothing was saved. {more}"
    todo = gaps(case) + [f"This normal request does not work: {g['name']} ({codes(g)})."
                         for g in seen["good_traffic"] if not g["all_match"]]
    return " ".join(["attack works, saved."] + (["Before you verify, put this right:"] + todo if todo else []))


def verify(findings: List[Finding], target: str, out: Path, *, origin: str = "", origin_host: str = "", environment: str = "",
           engagement: Optional[Dict[str, str]] = None, only: str = "", **opts) -> Dict[str, Any]:
    """Retest findings, save a new round for each, and write the closure report."""
    key = load_signing_key()
    if only and only not in {f.id for f in findings}:
        raise CaseError(f"no finding with id {only}")
    rows = []
    for f in findings:
        folder = out / f.stem
        problem = f.error
        if f.case and (not only or f.id == only):
            try:
                _retest(f.case, target, origin, origin_host, environment, folder, key, opts)
            except CaseError as exc:
                problem = str(exc)
        rows.append(_row(f, folder, problem))
    rows.sort(key=lambda r: (r["verdict"] == PROVEN, _SEVERITY.get(r["info"].get("severity", "").lower(), 5), r["id"]))
    doc = seal({
        "kind": "closure", "tool": f"PurpleOps {__version__}", "created": now(),
        "engagement": engagement or {}, "findings": rows,
    }, key)
    _save(out / "closure.json", doc)
    for name, text in _readable(doc).items():
        (out / name).write_bytes(text.encode("utf-8"))
    return doc


def _retest(case: Case, target: str, origin: str, origin_host: str, environment: str, folder: Path, key, opts: Dict) -> None:
    before_file = folder / "before.json"
    if not before_file.exists():
        raise CaseError("Nothing was captured before the fix, so there is nothing to compare with. If the fix is already "
                        "live and you still have the Burp export, run: purpleops capture FINDINGS --from EXPORT.xml")
    before = _read(before_file)["evidence"]
    earlier = _rounds(folder)
    previous = _read(earlier[-1])["seal"]["digest"] if earlier else None
    after = observe(case, target, **opts)
    # Ask the origin for the public site name, the way the firewall in front of it does.
    public = urlsplit(after["target"])
    behind = observe(case, origin, site=f"{public.scheme}://{origin_host or public.netloc}", **opts) if origin else None
    number = int(re.search(r"\d+", earlier[-1].name).group()) + 1 if earlier else 1
    _save(folder / f"round-{number}.json", seal({
        "kind": "round", "tool": f"PurpleOps {__version__}", "created": now(),
        "round": number, "previous": previous, "environment": environment,
        "case": {"id": case.id, "title": case.title, "digest": case.digest, **case.info},
        "result": judge(case, before, after, behind),
        "before": before, "after": after, "origin": behind,
    }, key))


def _row(f: Finding, folder: Path, problem: str) -> Dict[str, Any]:
    """One line of the closure report, built only from saved, unchanged evidence."""
    row: Dict[str, Any] = {
        "id": f.id, "title": f.case.title if f.case else f.file.name, "info": f.case.info if f.case else {},
        "rounds": [], "latest": None,
    }
    try:
        docs = [_read(p) for p in _rounds(folder)]
        for i, d in enumerate(docs):
            e = d["evidence"]
            if e["round"] != i + 1 or e["previous"] != (docs[i - 1]["seal"]["digest"] if i else None):
                raise CaseError("An earlier retest round is missing or was replaced.")
            row["rounds"].append({"round": e["round"], "verdict": e["result"]["verdict"], "at": e["after"]["at"],
                                  "environment": e["environment"], "digest": d["seal"]["digest"]})
        if docs:
            row["latest"] = docs[-1]["evidence"]
            if f.case and not problem and row["latest"]["case"]["digest"] != f.case.digest:
                problem = "The finding file was edited after its last retest. Run verify for it again."
        elif not problem:
            problem = "This finding has not been retested yet."
    except (CaseError, KeyError, TypeError) as exc:
        problem = str(exc) if isinstance(exc, CaseError) else "The saved evidence is damaged."
    if problem:
        result = {"verdict": NOT_TESTED, "meaning": MEANING[NOT_TESTED], "reasons": [problem], "notes": []}
    else:
        result = row["latest"]["result"]
    return {**row, "verdict": result["verdict"], "result": result}


def _readable(doc: Dict[str, Any]) -> Dict[str, str]:
    """The files people open. Both are made only from the sealed JSON, so they can be checked against it."""
    return {"closure.html": render_closure(doc), "closure.csv": "\ufeff" + _csv(doc["evidence"]["findings"])}


def _csv(rows: List[Dict[str, Any]]) -> str:
    def safe(value: Any) -> str:
        """Stop a spreadsheet from running a cell that starts like a formula."""
        text = str(value)
        return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["ID", "Title", "Severity", "CWE", "CVE", "CVSS", "Result", "Rounds", "Last tested (UTC)", "Reason"])
    for r in rows:
        i = r["info"]
        w.writerow([safe(x) for x in (
            r["id"], r["title"], i.get("severity", ""), i.get("cwe", ""), i.get("cve", ""), i.get("cvss", ""),
            r["verdict"], len(r["rounds"]), r["rounds"][-1]["at"] if r["rounds"] else "",
            " ".join(r["result"]["reasons"]))])
    return buf.getvalue()


def check_path(path: Union[str, Path], expected_key: str = "") -> List[Tuple[str, bool, str]]:
    """Check one evidence file, or every one in a folder including the links between rounds."""
    path = Path(path)
    if path.is_file():
        files = [path]
    else:
        files = sorted(path.rglob("*.json"))
        if not files:
            raise CaseError(f"no evidence files in {path}")
    out, intact = [], {}
    for f in files:
        try:
            doc = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            doc = None
        ok, message = check(doc, expected_key)
        name = str(f.relative_to(path)) if path.is_dir() else f.name
        out.append((name, ok, message))
        if check(doc)[0]:  # unchanged, whoever signed it: good enough to check the links between rounds
            intact[f] = doc
    if path.is_dir():
        for folder in sorted({f.parent for f in files}):
            previous = None
            for i, f in enumerate(_rounds(folder), 1):
                e = intact[f]["evidence"] if f in intact else None
                if e is None:
                    break  # already reported above as changed
                if e.get("round") != i or e.get("previous") != previous:
                    out.append((folder.name, False, "A retest round is missing or was replaced."))
                    break
                previous = intact[f]["seal"]["digest"]
        closure = intact.get(path / "closure.json")
        if closure and closure["evidence"].get("tool") == f"PurpleOps {__version__}":
            for name, text in _readable(closure).items():
                if (path / name).exists():
                    same = (path / name).read_bytes() == text.encode("utf-8")
                    out.append((name, same, "Matches closure.json." if same else "CHANGED: does not match closure.json."))
        elif closure:
            out.append(("closure.html", True, f"Not compared: it was made by {closure['evidence'].get('tool')}."))
        on_disk = {d["seal"]["digest"] for d in intact.values()}
        for r in closure["evidence"].get("findings", []) if closure else []:
            if any(x["digest"] not in on_disk for x in r["rounds"]):
                out.append((r["id"], False, "The closure report lists a retest round that is missing or was changed."))
    return out
