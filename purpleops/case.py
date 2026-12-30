"""Loads and checks a finding, written as YAML or JSON."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Tuple, Union

import yaml

from purpleops.redact import NOT_SHOWN, hide_fields, redact_scan_results

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
PLACEHOLDER = "FILL_ME_IN"  # written by the importer; a finding that still has it cannot run
LOGIN_HEADER = re.compile(r"^(cookie|authorization|proxy-authorization)$|token|api-?key|session|secret", re.I)

# Values that a site hands out for one form or a short time.
_ONE_TIME = re.compile(
    r"""([\w.-]{0,40}(?:csrf|xsrf|nonce|authenticity_token|verificationtoken|viewstate)[\w.-]{0,40})\\*"?\s*[=:]\s*\\*"?([^&"\s,;}\\]+)""", re.I)

INFO_KEYS = ("severity", "cwe", "cve", "cvss")
_CASE_KEYS = {"id", "title", "attack", "related", "good_traffic", "secrets", *INFO_KEYS}
_PROBE_KEYS = {"name", "path", "method", "params", "headers", "json", "form", "body"}
_MATCH_KEYS = {"status", "body_contains", "body_regex", "header_regex", "header_missing"}


class CaseError(ValueError):
    """The finding is missing something or is not valid."""


class _Loader(yaml.SafeLoader):
    """YAML without its surprises: 'no', 12:30, 007 and 2026-01-01 stay the text you typed."""
    yaml_implicit_resolvers: Dict[str, list] = {}

    def construct_mapping(self, node, deep=False):
        keys = [key.value for key, _ in node.value]
        twice = next((k for k in keys if keys.count(k) > 1), None)
        if twice is not None:  # YAML would quietly drop the first one
            raise yaml.YAMLError(f"'{twice}' is listed twice, the second time near line {node.start_mark.line + 1}")
        return super().construct_mapping(node, deep)


for _tag, _pattern, _first in (
        ("bool", r"true|True|TRUE|false|False|FALSE", "tTfF"), ("null", r"~|null|Null|NULL|", ["~", "n", "N", ""]),
        ("int", r"-?(0|[1-9][0-9]*)", "-0123456789"), ("float", r"-?(0|[1-9][0-9]*)\.[0-9]+", "-0123456789"), ("merge", "<<", "<")):
    _Loader.add_implicit_resolver(f"tag:yaml.org,2002:{_tag}", re.compile(f"^(?:{_pattern})$"), list(_first))


def read_yaml(path: Union[str, Path]) -> Dict[str, Any]:
    try:
        raw = yaml.load(Path(path).read_text(encoding="utf-8-sig"), Loader=_Loader)  # noqa: S506 - built on SafeLoader
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise CaseError(f"cannot read {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise CaseError(f"{path}: must be a mapping")
    return raw


def _only(raw: Dict, allowed: set, where: str) -> None:
    """A misspelt key must not be skipped in silence: 'relatd' would mean an endpoint is never tested."""
    unknown = sorted(str(k) for k in set(raw) - allowed)
    if unknown:
        raise CaseError(f"{where}: unknown key {', '.join(unknown)}. It can have: {', '.join(sorted(allowed))}")


def _header_name(name: Any, where: str) -> str:
    if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", str(name)):
        raise CaseError(f"{where}: {name!r} is not a valid header name")
    return str(name)


def _header_value(value: Any) -> str:
    """YAML turns true into a boolean, but the header should say 'true', not 'True'."""
    return "" if value is None else str(value).lower() if isinstance(value, bool) else str(value)


@dataclass(frozen=True)
class Match:
    """All given conditions must hold for the answer to match."""
    status: List[int] = field(default_factory=list)
    body_contains: List[str] = field(default_factory=list)
    body_regex: str = ""
    header_regex: Dict[str, str] = field(default_factory=dict)
    header_missing: List[str] = field(default_factory=list)

    @classmethod
    def parse(cls, raw: Any, where: str) -> "Match":
        if not isinstance(raw, dict) or not raw:
            raise CaseError(f"{where}: needs at least one of {', '.join(sorted(_MATCH_KEYS))}")
        _only(raw, _MATCH_KEYS, where)

        def many(key: str) -> list:
            value = raw.get(key)
            return [] if value is None else list(value) if isinstance(value, (list, tuple)) else [value]
        contains, missing, headers = many("body_contains"), many("header_missing"), raw.get("header_regex") or {}
        if not isinstance(headers, dict):
            raise CaseError(f"{where}.header_regex: must be a mapping, like {{Location: evil.example}}")
        try:
            made = cls(
                status=[int(s) for s in many("status")],
                body_contains=[str(c) for c in contains],
                body_regex=str(raw.get("body_regex") or ""),
                header_regex={_header_name(k, where): str(v) for k, v in headers.items()},
                header_missing=[_header_name(m, where) for m in missing],
            )
            for pattern in (made.body_regex, *made.header_regex.values()):
                re.compile(pattern)
        except (re.error, ValueError, TypeError) as exc:
            raise exc if isinstance(exc, CaseError) else CaseError(f"{where}: {exc}") from exc
        if not made.given() or "" in made.body_contains or "" in made.header_regex.values():
            raise CaseError(f"{where}: conditions must not be empty")
        return made

    def given(self) -> Dict[str, Any]:
        """Only the conditions that were set."""
        return {k: v for k, v in asdict(self).items() if v}

    @property
    def looks_inside(self) -> bool:
        """True if it checks what came back, and not just that something did."""
        return bool(self.body_contains or self.body_regex or self.header_regex)

    @property
    def header_names(self) -> List[str]:
        return [*self.header_regex, *self.header_missing]

    def matches(self, status: int, body: str, headers: Dict[str, List[str]]) -> bool:
        """headers: lower-case name -> values."""
        if self.status and status not in self.status:
            return False
        if any(text not in body for text in self.body_contains):
            return False
        if self.body_regex and not re.search(self.body_regex, body):
            return False
        for name, pattern in self.header_regex.items():
            if not any(re.search(pattern, v, re.I) for v in headers.get(name.lower(), [])):
                return False
        # One header still missing is enough: adding two out of three is not a fix.
        return not self.header_missing or any(name.lower() not in headers for name in self.header_missing)


@dataclass(frozen=True)
class Probe:
    """One request, plus how to read the answer."""
    name: str
    path: str
    match: Match
    fixed: Optional[Match] = None
    method: str = "GET"
    params: Dict[str, Any] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)
    json_body: Any = None
    form: Dict[str, Any] = field(default_factory=dict)
    body: str = ""

    @classmethod
    def parse(cls, raw: Any, match_key: str, where: str, default: Optional[Dict] = None) -> "Probe":
        if not isinstance(raw, dict):
            raise CaseError(f"{where}: must be a mapping")
        is_attack = match_key == "vulnerable_if"
        _only(raw, _PROBE_KEYS | {match_key} | ({"fixed_if"} if is_attack else set()), where)
        raw = {**(default or {}), **raw}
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
            match=Match.parse(raw.get(match_key), f"{where}.{match_key}"),
            fixed=Match.parse(raw["fixed_if"], f"{where}.fixed_if") if raw.get("fixed_if") else None,
            method=str(raw.get("method", "GET")).upper(),
            params=raw.get("params") or {},
            headers={_header_name(k, f"{where}.headers"): _header_value(v) for k, v in (raw.get("headers") or {}).items()},
            json_body=raw.get("json"),
            form=raw.get("form") or {},
            body=str(raw.get("body") or ""),
        )

    @property
    def login(self) -> FrozenSet[Tuple[str, str]]:
        """The headers that say who is making the request."""
        return frozenset((k.lower(), v) for k, v in self.headers.items() if LOGIN_HEADER.search(k) or "${" in v)

    @property
    def one_time(self) -> FrozenSet[Tuple[str, str]]:
        """Form tokens in the request. Once they run out, the attack fails without any fix."""
        return frozenset(_ONE_TIME.findall(json.dumps([self.path, self.params, self.form, self.json_body, self.body], default=str)))

    @property
    def _safe_headers(self) -> Dict[str, str]:
        """A login typed into the file is left out. ${NAME} is kept, because it is not the secret itself."""
        return {k: NOT_SHOWN if LOGIN_HEADER.search(k) and "${" not in v else v for k, v in self.headers.items()}

    @property
    def digest(self) -> str:
        """
        Identifies the request and its check, so an edit after the capture is noticed.

        The name and fixed_if are not part of it: they cannot turn a failed retest into a pass.
        """
        parts = [self.method, self.path, self.params, self._safe_headers, self.json_body, self.form, self.body, self.match.given()]
        return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()

    def for_evidence(self) -> Dict[str, Any]:
        """What was sent and how the answer was read, without secrets, so the proof makes sense on its own."""
        sent = {"json": self.json_body, "form": self.form, "body": self.body}
        return {
            "name": self.name,
            "digest": self.digest,
            "request": {"method": self.method, "path": hide_fields(self.path), "params": hide_fields(self.params),
                        "headers": self._safe_headers, "logged_in": bool(self.login),
                        **{k: hide_fields(v) for k, v in sent.items() if v not in (None, "", {})}},
            "check": redact_scan_results(self.match.given()),
            **({"fixed_if": redact_scan_results(self.fixed.given())} if self.fixed else {}),
        }


@dataclass(frozen=True)
class Case:
    id: str
    title: str
    info: Dict[str, str]  # severity, cwe, cve, cvss: shown in reports, not used for the verdict
    attack: Probe
    related: List[Probe]
    good_traffic: List[Probe]
    secrets: FrozenSet[str]  # environment variables that may be used anywhere in a request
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


def load_case(path: Union[str, Path]) -> Case:
    raw = read_yaml(path)
    if PLACEHOLDER in json.dumps(raw, default=str):
        raise CaseError(f"{Path(path).name} is still a draft. Replace every {PLACEHOLDER}.")
    _only(raw, _CASE_KEYS, Path(path).name)
    for key in ("id", "title", "attack"):
        if not raw.get(key):
            raise CaseError(f"{path}: '{key}' is required")
    secrets = raw.get("secrets") or []
    if not isinstance(secrets, list) or not all(re.fullmatch(r"[A-Z][A-Z0-9_]*", str(s)) for s in secrets):
        raise CaseError(f"{path}: secrets must be a list of environment variables in capitals, like [PASSWORD]")
    for key in ("related", "good_traffic"):
        if not isinstance(raw.get(key) or [], list):
            raise CaseError(f"{path}: '{key}' must be a list, so start each entry with '-'")

    attack = Probe.parse(raw["attack"], "vulnerable_if", "attack")
    same_check = {k: raw["attack"][k] for k in ("vulnerable_if", "fixed_if") if k in raw["attack"]}
    related = [Probe.parse(r, "vulnerable_if", f"related[{i}]", same_check) for i, r in enumerate(raw.get("related") or [])]
    good = [Probe.parse(r, "expect", f"good_traffic[{i}]", {"expect": {"status": 200}})
            for i, r in enumerate(raw.get("good_traffic") or [])]
    return Case(
        id=str(raw["id"]), title=str(raw["title"]),
        info={k: str(raw[k]) for k in INFO_KEYS if raw.get(k) not in (None, "")},
        attack=attack, related=related, good_traffic=good, secrets=frozenset(secrets),
        digest=hashlib.sha256(json.dumps(raw, sort_keys=True, default=str).encode()).hexdigest(),
    )
