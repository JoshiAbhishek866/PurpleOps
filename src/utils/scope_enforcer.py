"""
Target Scope Enforcer for PurpleOps

Decides whether PurpleOps may send traffic to a target. It fails closed: with
no allowlist, nothing is allowed.

Set the allowlist with the ALLOWED_TARGETS environment variable:

    ALLOWED_TARGETS=localhost,127.0.0.1,staging.example.com,*.test.example.com,10.0.0.0/8
"""

import ipaddress
import logging
import os
from typing import List, Optional, Union
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


class ScopeError(PermissionError):
    """Raised when a target is outside the allowed scope."""


class ScopeEnforcer:
    """
    Validates targets against an allowlist before any request is sent.

    Entries can be:
    - a host:           staging.example.com
    - a wildcard:       *.example.com   (also matches example.com)
    - an IP or CIDR:    10.0.0.0/8
    - a URL:            https://staging.example.com  (only the host is used)

    AGENT_KILL_SWITCH=true blocks everything.
    """

    def __init__(self, allowed_targets: Optional[List[str]] = None):
        self.allowed_hosts: set = set()
        self.allowed_suffixes: List[str] = []
        self.allowed_cidrs: List[IPNetwork] = []

        if allowed_targets is None:
            allowed_targets = os.getenv("ALLOWED_TARGETS", "").split(",")
        for entry in allowed_targets:
            self._add(entry.strip().lower())

    def _add(self, entry: str):
        if not entry:
            return
        try:
            self.allowed_cidrs.append(ipaddress.ip_network(entry, strict=False))
            return
        except ValueError:
            pass
        if entry.startswith("*."):
            self.allowed_suffixes.append(entry[2:])
            return
        host = self._extract_hostname(entry)
        if host:
            self.allowed_hosts.add(host)

    @staticmethod
    def is_kill_switch_active() -> bool:
        """Check if the global kill switch is engaged."""
        return os.getenv("AGENT_KILL_SWITCH", "").lower() in ("1", "true", "yes")

    def is_allowed(self, target: str) -> bool:
        """Return True only if the target's host is on the allowlist."""
        if self.is_kill_switch_active():
            logger.warning("Kill switch is ACTIVE - all traffic blocked")
            return False

        host = self._extract_hostname(target)
        if not host:
            return False
        if host in self.allowed_hosts:
            return True
        if any(host == s or host.endswith("." + s) for s in self.allowed_suffixes):
            return True
        ip = self._extract_ip(host)
        if ip and any(ip.version == net.version and ip in net for net in self.allowed_cidrs):
            return True

        logger.warning("Target %r is not in the allowed scope", target)
        return False

    def enforce(self, target: str) -> None:
        """Raise ScopeError unless the target is allowed."""
        if self.is_kill_switch_active():
            raise ScopeError("Kill switch is on (AGENT_KILL_SWITCH). Nothing will be sent.")
        if not self.is_allowed(target):
            raise ScopeError(
                f"Target {target!r} is not in scope. Add its host to ALLOWED_TARGETS "
                "only if you own it or have written permission to test it."
            )

    @staticmethod
    def _extract_hostname(target: str) -> Optional[str]:
        """
        Host part of a URL, host:port or bare host.

        Uses a real URL parser so that http://good.com@evil.com and
        http://evil.com#.good.com both resolve to evil.com.
        """
        text = (target or "").strip().lower()
        if not text or "\\" in text or any(c.isspace() for c in text):
            return None
        try:
            if ipaddress.ip_address(text):  # bare IPv6 has colons but no brackets
                return text
        except ValueError:
            pass
        try:
            host = urlsplit(text if "://" in text else f"//{text}").hostname
        except ValueError:
            return None
        return host.rstrip(".") if host else None

    @staticmethod
    def _extract_ip(text: str) -> Optional[IPAddress]:
        """Try to parse text as an IP address."""
        try:
            return ipaddress.ip_address(text)
        except ValueError:
            return None
