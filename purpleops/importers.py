"""
Turns requests saved from Burp Suite into draft finding files.

Reads a Burp XML export (saved items or reported issues) or one raw HTTP
request in a text file. Cookies and tokens are never written to the draft:
they are replaced with ${NAME}, to be set as environment variables.
"""
from __future__ import annotations

import base64
import binascii
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Tuple
from urllib.parse import urlsplit

import yaml

from purpleops.case import _LOGIN_HEADER, PLACEHOLDER, CaseError

# Set by the HTTP client, or noise that makes answers depend on the browser or its cache.
_DROP = re.compile(r"^(host|content-length|connection|accept-encoding|user-agent|priority|te|transfer-encoding|"
                   r"upgrade-insecure-requests|if-none-match|if-modified-since|cache-control|pragma|proxy-connection|sec-.*)$", re.I)

_HEADER = """# Draft made from: {source}
# Host in the export: {host}
#
# Before you can run this finding, replace every {ph}:
#   1. vulnerable_if: how to tell that the attack worked. Pick text that only
#      appears when it works.{hint}
#   2. good_traffic: requests that normal users make and that must keep working,
#      with text that shows the page really loaded. {login}
#   3. related (optional): other endpoints that may have the same hole.
"""


def _text(node, tag: str) -> str:
    found = node.find(tag)
    return (found.text or "").strip() if found is not None else ""


def _message(node, tag: str) -> bytes:
    found = node.find(tag)
    if found is None or not found.text:
        return b""
    if found.get("base64") == "true":
        try:
            return base64.b64decode(found.text)
        except binascii.Error as exc:
            raise CaseError(f"damaged {tag} in the export: {exc}") from exc
    return found.text.encode()


def _parse_xml(data: bytes) -> List[Dict[str, Any]]:
    if b"<!ENTITY" in data:  # Burp never writes these; they are used to attack XML readers
        raise CaseError("this XML file defines entities, so it was not opened")
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise CaseError(f"not a valid Burp XML export: {exc}") from exc
    out = []
    if root.tag == "items":
        for item in root.findall("item"):
            comment = _text(item, "comment")
            out.append({"title": comment or f"{_text(item, 'method')} {_text(item, 'path')}".strip(), "severity": "",
                        "host": urlsplit(_text(item, "url")).netloc or _text(item, "host"),
                        "request": _message(item, "request"), "response": _message(item, "response")})
    elif root.tag == "issues":
        for issue in root.findall("issue"):
            pair = issue.find("requestresponse")
            severity = _text(issue, "severity")
            cwe = re.search(r"CWE-\d+", _text(issue, "vulnerabilityClassifications"))
            out.append({"title": _text(issue, "name"), "severity": "Info" if severity == "Information" else severity,
                        "cwe": cwe.group() if cwe else "", "host": urlsplit(_text(issue, "host")).netloc,
                        "request": _message(pair, "request") if pair is not None else b"",
                        "response": _message(pair, "response") if pair is not None else b""})
    else:
        raise CaseError("this is not a Burp export. Use 'Save selected items' or 'Report selected issues' (XML) in Burp.")
    return out


def parse_request(raw: bytes) -> Tuple[Dict[str, Any], str]:
    """Split a raw HTTP request into a finding's request fields. Returns (fields, host)."""
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        head, _, body = raw.partition(b"\n\n")
    lines = head.decode("latin-1").replace("\r\n", "\n").strip("\n").split("\n")
    first = re.fullmatch(r"([A-Za-z]+) (\S.*?)(?: HTTP/[\d.]+)?", lines[0].strip())
    if not first:
        raise CaseError("the first line is not an HTTP request line")
    method, path = first.groups()
    host = ""
    if re.match(r"https?://", path):  # some tools write the full address
        parts = urlsplit(path)
        host, path = parts.netloc, path.split(parts.netloc, 1)[1] or "/"
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        name, colon, value = line.partition(":")
        name, value = name.strip(), value.strip()
        if not colon or not name:
            continue
        if name.lower() == "host":
            host = host or value
        elif not _DROP.match(name):
            headers[name] = value
    fields: Dict[str, Any] = {"method": method.upper(), "path": path}
    if headers:
        fields["headers"] = headers
    if body.strip():
        try:
            fields["body"] = body.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CaseError("the request body is binary, which is not supported yet") from exc
    return fields, host


def import_file(source: Path, out: Path) -> Dict[str, Any]:
    """Write one draft per request. Existing files are never overwritten."""
    try:
        data = source.read_bytes()
    except OSError as exc:
        raise CaseError(f"cannot read {source}: {exc}") from exc
    if data.lstrip(b"\xef\xbb\xbf \r\n\t").startswith(b"<"):
        items = _parse_xml(data)
    else:
        items = [{"title": source.stem, "severity": "", "host": "", "request": data, "response": b""}]
    if not items:
        raise CaseError(f"{source} has no requests in it")

    out.mkdir(parents=True, exist_ok=True)
    used = [int(m.group(1)) for f in out.iterdir() if (m := re.match(r"F-(\d+)", f.name))]
    number = max(used, default=0)
    names: Dict[str, str] = {}   # secret value -> variable name, so a shared session is asked for once
    files, skipped, variables = [], [], []

    for item in items:
        if not item["request"]:
            skipped.append((item["title"], "no request was saved with it"))
            continue
        try:
            fields, host = parse_request(item["request"])
        except CaseError as exc:
            skipped.append((item["title"], str(exc)))
            continue
        number += 1
        fid = f"F-{number:03d}"
        login = {}
        for name, value in fields.get("headers", {}).items():
            if _LOGIN_HEADER.search(name) and value:
                scheme, _, rest = value.partition(" ")
                prefix, secret = (scheme + " ", rest) if name.lower().endswith("authorization") and rest else ("", value)
                if secret not in names:
                    names[secret] = f"F{number:03d}_" + re.sub(r"\W", "_", name).upper()
                    variables.append((names[secret], name, item["host"] or host))
                fields["headers"][name] = login[name] = prefix + "${" + names[secret] + "}"
        status = re.match(rb"HTTP/[\d.]+ (\d{3})", item["response"])
        draft = {
            "id": fid, "title": item["title"] or fid,
            **{k: item[k] for k in ("severity", "cwe") if item.get(k)},
            "attack": {"name": "Reported request", **fields, "vulnerable_if": {"body_contains": PLACEHOLDER}},
            "related": [],
            "good_traffic": [{"name": "Normal request", "path": f"/{PLACEHOLDER}",
                              **({"headers": login} if login else {}), "expect": {"status": 200, "body_contains": PLACEHOLDER}}],
        }
        note = _HEADER.format(
            source=_line(source.name), host=_line(item["host"] or host or "not stated"), ph=PLACEHOLDER,
            hint=f" When this was saved, the server answered {status.group(1).decode()}." if status else "",
            login="Keep the login headers on at least one, to show the login still works." if login else "Add at least one.")
        slug = re.sub(r"[^a-z0-9]+", "-", draft["title"].lower()).strip("-")[:50].strip("-")
        file = out / f"{fid}{'-' + slug if slug else ''}.yaml"
        file.write_text(note + "\n" + yaml.safe_dump(draft, sort_keys=False, allow_unicode=True, width=100), encoding="utf-8")
        files.append(file)
    return {"files": files, "skipped": skipped, "variables": variables}


def _line(text: str) -> str:
    """Keep outside text on one comment line, so it cannot add YAML of its own."""
    return re.sub(r"[^\x20-\x7e]", "?", text)[:200]
