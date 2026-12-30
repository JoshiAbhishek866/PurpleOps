"""Loads and checks a finding, written as YAML or JSON."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Tuple, Union

import yaml

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
PLACEHOLDER = "FILL_ME_IN"  # written by the importer; a finding that still has it cannot run
_MATCH_KEYS = {"status", "body_contains", "body_regex"}
_LOGIN_HEADER = re.compile(r"^(cookie|authorization|proxy-authorization)$|token|api-?key|session|secret", re.I)


class CaseError(ValueError):
    """The finding is missing something or is not valid."""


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
        status = [status] if isinstance(status, int) else list(status or [])
        contains = [contains] if isinstance(contains, str) else list(contains or [])
        regex = raw.get("body_regex", "") or ""
        if not (status or contains or regex) or "" in contains:
            raise CaseError(f"{where}: conditions must not be empty")
        try:
            re.compile(regex)
            codes = [int(s) for s in status]
        except (re.error, ValueError, TypeError) as exc:
            raise CaseError(f"{where}: {exc}") from exc
        return cls(status=codes, body_contains=[str(c) for c in contains], body_regex=regex)

    @property
    def reads_body(self) -> bool:
        return bool(self.body_contains or self.body_regex)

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
    body: str = ""

    @classmethod
    def parse(cls, raw: Any, match_key: str, where: str, default_match: Any = None) -> "Probe":
        if not isinstance(raw, dict):
            raise CaseError(f"{where}: must be a mapping")
        path = str(raw.get("path", ""))
        # The target host only ever comes from the command line, where it is scope-checked.
        if not path.startswith("/") or path.startswith("//") or "\\" in path.split("?")[0]:
            raise CaseError(f"{where}: path must start with a single '/' and must not contain a host")
        if sum(bool(raw.get(k)) for k in ("json", "form", "body")) > 1:
            raise CaseError(f"{where}: use only one of json, form or body")
        for key in ("params", "headers", "form"):
            if not isinstance(raw.get(key) or {}, dict):
                raise CaseError(f"{where}.{key}: must be a mapping")
        return cls(
            name=str(raw.get("name", path)),
            path=path,
            match=Match.parse(raw.get(match_key, default_match), f"{where}.{match_key}"),
            method=str(raw.get("method", "GET")).upper(),
            params=raw.get("params") or {},
            headers={str(k): str(v) for k, v in (raw.get("headers") or {}).items()},
            json_body=raw.get("json"),
            form=raw.get("form") or {},
            body=str(raw.get("body") or ""),
        )

    @property
    def login(self) -> FrozenSet[Tuple[str, str]]:
        """The headers that say who is making the request."""
        return frozenset((k.lower(), v) for k, v in self.headers.items() if _LOGIN_HEADER.search(k) or "${" in v)


@dataclass(frozen=True)
class Case:
    id: str
    title: str
    info: Dict[str, str]  # severity, cwe, cve, cvss: shown in reports, not used for the verdict
    attack: Probe
    related: List[Probe]
    good_traffic: List[Probe]
    digest: str

    @property
    def probes(self) -> List[Probe]:
        return [self.attack, *self.related, *self.good_traffic]

    @property
    def stem(self) -> str:
        """The id as a safe file name."""
        return "".join(c if c.isalnum() or c in "-_" else "_" for c in self.id)

    @property
    def writes(self) -> List[str]:
        """Requests that could change data."""
        return [f"{p.method} {p.path}" for p in self.probes if p.method not in SAFE_METHODS]


INFO_KEYS = ("severity", "cwe", "cve", "cvss")


def load_case(path: Union[str, Path]) -> Case:
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
        raw = yaml.safe_load(text)
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise CaseError(f"cannot read {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise CaseError(f"{path}: must be a mapping")
    if PLACEHOLDER in json.dumps(raw, default=str):
        raise CaseError(f"{Path(path).name} is still a draft. Replace every {PLACEHOLDER}.")
    for key in ("id", "title", "attack"):
        if not raw.get(key):
            raise CaseError(f"{path}: '{key}' is required")

    attack = Probe.parse(raw["attack"], "vulnerable_if", "attack")
    default = raw["attack"]["vulnerable_if"]
    related = [Probe.parse(r, "vulnerable_if", f"related[{i}]", default)
               for i, r in enumerate(raw.get("related") or [])]
    good = [Probe.parse(r, "expect", f"good_traffic[{i}]", {"status": 200})
            for i, r in enumerate(raw.get("good_traffic") or [])]
    return Case(
        id=str(raw["id"]), title=str(raw["title"]),
        info={k: str(raw[k]) for k in INFO_KEYS if raw.get(k) not in (None, "")},
        attack=attack, related=related, good_traffic=good,
        digest=hashlib.sha256(json.dumps(raw, sort_keys=True, default=str).encode()).hexdigest(),
    )
