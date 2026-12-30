"""
Seals evidence so that anyone can check it later.

With a signing key, the seal is an Ed25519 signature. The client, the auditor
or a regulator can check it with the public key alone, without any secret.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

DEFAULT_KEY = Path.home() / ".purpleops" / "signing.key"


class SigningKeyError(ValueError):
    """The signing key is missing or cannot be used."""


def _raw(pub: Ed25519PublicKey) -> bytes:
    return pub.public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)


def fingerprint(raw_key: bytes) -> str:
    """Short form of a public key, easy to read out over the phone."""
    h = hashlib.sha256(raw_key).hexdigest()[:24]
    return "-".join(h[i:i + 4] for i in range(0, 24, 4))


def create_key(path: Path) -> str:
    """Make a new key pair and return its fingerprint. Never overwrites an existing key."""
    pub_path = path.with_suffix(".pub")
    if path.exists() or pub_path.exists():
        raise SigningKeyError(f"{path} already exists. Reports signed with it can only be checked with that key, so it was kept.")
    path.parent.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    raw = _raw(key.public_key())
    pub_path.write_text(base64.b64encode(raw).decode() + "\n", encoding="ascii")
    return fingerprint(raw)


def load_signing_key() -> Optional[Ed25519PrivateKey]:
    """PURPLEOPS_SIGNING_KEY if set, else the default key if there is one, else None."""
    env = os.getenv("PURPLEOPS_SIGNING_KEY", "")
    path = Path(env) if env else DEFAULT_KEY
    if not path.exists():
        if env:
            raise SigningKeyError(f"signing key not found: {path}")
        return None
    try:
        key = ser.load_pem_private_key(path.read_bytes(), password=None)
    except (ValueError, TypeError) as exc:
        raise SigningKeyError(f"cannot read signing key {path}: {exc}") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise SigningKeyError(f"{path} is not an Ed25519 key. Make one with: purpleops keygen")
    return key


def _canonical(payload: Any) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def seal(payload: Dict[str, Any], key: Optional[Ed25519PrivateKey]) -> Dict[str, Any]:
    data = _canonical(payload)
    out = {"digest": hashlib.sha256(data).hexdigest()}
    if key:
        out["signature"] = base64.b64encode(key.sign(data)).decode()
        out["public_key"] = base64.b64encode(_raw(key.public_key())).decode()
    return {"evidence": payload, "seal": out}


def check(doc: Any, expected_key: str = "") -> Tuple[bool, str]:
    """
    Check a sealed file. expected_key is the auditor's public key (base64).

    Without expected_key, a valid signature only shows that the file has not
    changed since *someone* signed it, so the message asks the reader to
    compare the fingerprint.
    """
    try:
        data, s = _canonical(doc["evidence"]), doc["seal"]
        if hashlib.sha256(data).hexdigest() != s["digest"]:
            return False, "CHANGED: this file was edited after it was created."
        if "signature" not in s:
            if expected_key:
                return False, "NOT SIGNED: a signature was expected."
            return True, "Not signed. No accidental changes, but anyone could have edited it on purpose."
        raw = base64.b64decode(s["public_key"], validate=True)
        if expected_key and base64.b64decode(expected_key.strip(), validate=True) != raw:
            return False, f"WRONG SIGNER: signed by {fingerprint(raw)}, not by the key you gave."
        Ed25519PublicKey.from_public_bytes(raw).verify(base64.b64decode(s["signature"], validate=True), data)
    except InvalidSignature:
        return False, "BAD SIGNATURE: this file was edited after it was signed."
    except (KeyError, TypeError, ValueError):
        return False, "This is not a PurpleOps evidence file, or it is damaged."
    if expected_key:
        return True, f"Valid. Signed by {fingerprint(raw)}, the key you gave."
    return True, f"Valid signature by {fingerprint(raw)}. Compare this with the fingerprint your auditor gave you."
