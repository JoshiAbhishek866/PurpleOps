"""Loads and checks a proof case: one finding, written as YAML or JSON."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List

import yaml

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
_MATCH_KEYS = {"status", "body_contains", "body_regex"}


class CaseError(ValueError):
    """The case file is missing something or is not valid."""


@dataclass(frozen=True)
class Match:
    """All given conditions must hold for the response to match."""
    status: List[int] = field(default_factory=list)
    body_contains: List[str] = field(default_factory=list)
    body_regex: str = ""

    @classmethod
    def parse(cls, raw: Any, where: str) -> "Match":
        if not isinstance(raw, dict) or not raw:
            raise CaseError(f"{where}: needs at least one of {sorted(_MATCH_KEYS)}")
        unknown = set(raw) - _MATCH_KEYS
        if unknown:
            raise CaseError(f"{where}: unknown keys {sorted(unknown)}")
        status = raw.get("status", [])
        contains = raw.get("body_contains", [])
        status = [status] if isinstance(status, int) else list(status)
        contains = [contains] if isinstance(contains, str) else list(contains)
        regex = raw.get("body_regex", "") or ""
        if not (status or contains or regex) or "" in contains:
            raise CaseError(f"{where}: conditions must not be empty")
        try:
            re.compile(regex)
        except re.error as exc:
            raise CaseError(f"{where}: bad body_regex: {exc}") from exc
        return cls(status=[int(s) for s in status], body_contains=[str(c) for c in contains], body_regex=regex)

    def matches(self, status: int, body: str) -> bool:
        if self.status and status not in self.status:
            return False
        if any(text not in body for text in self.body_contains):
            return False
        return not self.body_regex or re.search(self.body_regex, body) is not None


@dataclass(frozen=True)
class Probe:
    """One request, plus how to read the answer."""
    name: str
    path: str
    match: Match
    method: str = "GET"
    params: Dict[str, Any] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)
    json_body: Any = None
    form: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def parse(cls, raw: Any, match_key: str, where: str, default_match: Any = None) -> "Probe":
        if not isinstance(raw, dict):
            raise CaseError(f"{where}: must be a mapping")
        path = str(raw.get("path", ""))
        # The target host only ever comes from the command line, where it is scope-checked.
        if not path.startswith("/") or path.startswith("//") or "\\" in path:
            raise CaseError(f"{where}: path must start with a single '/' and must not contain a host")
        return cls(
            name=str(raw.get("name", path)),
            path=path,
            match=Match.parse(raw.get(match_key, default_match), f"{where}.{match_key}"),
            method=str(raw.get("method", "GET")).upper(),
            params=raw.get("params") or {},
            headers={str(k): str(v) for k, v in (raw.get("headers") or {}).items()},
            json_body=raw.get("json"),
            form=raw.get("form") or {},
        )


@dataclass(frozen=True)
class Case:
    id: str
    title: str
    severity: str
    cwe: str
    attack: Probe
    related: List[Probe]
    good_traffic: List[Probe]
    digest: str

    @property
    def probes(self) -> List[Probe]:
        return [self.attack, *self.related, *self.good_traffic]

    @property
    def writes(self) -> List[str]:
        """Names of requests that could change data."""
        return [f"{p.method} {p.path}" for p in self.probes if p.method not in SAFE_METHODS]


def load_case(path: str | Path) -> Case:
    try:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise CaseError(f"cannot read {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise CaseError(f"{path}: must be a mapping")
    for key in ("id", "title", "attack"):
        if not raw.get(key):
            raise CaseError(f"{path}: '{key}' is required")

    attack = Probe.parse(raw["attack"], "vulnerable_if", "attack")
    default = raw["attack"]["vulnerable_if"]
    related = [
        Probe.parse(r, "vulnerable_if", f"related[{i}]", default)
        for i, r in enumerate(raw.get("related") or [])
    ]
    good = [
        Probe.parse(r, "expect", f"good_traffic[{i}]", {"status": 200})
        for i, r in enumerate(raw.get("good_traffic") or [])
    ]
    digest = hashlib.sha256(json.dumps(raw, sort_keys=True, default=str).encode()).hexdigest()
    return Case(
        id=str(raw["id"]), title=str(raw["title"]), severity=str(raw.get("severity", "")),
        cwe=str(raw.get("cwe", "")), attack=attack, related=related, good_traffic=good, digest=digest,
    )
