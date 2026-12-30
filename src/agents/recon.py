"""ReconAgent — passive reconnaissance (DNS, WHOIS, subdomain enumeration)."""
from __future__ import annotations
import socket
import time
from src.contracts.task_result import TaskResult
from src.utils.scope_enforcer import ScopeEnforcer


class ReconAgent:
    """Reconnaissance specialist: enumerates targets without active probing."""

    def __init__(self, agent_id: str = "recon-1"):
        self.agent_id = agent_id
        self.scope_enforcer = ScopeEnforcer()

    def execute(self, target: str) -> TaskResult:
        if hasattr(self, 'scope_enforcer') and self.scope_enforcer:
            self.scope_enforcer.enforce(target)
        t0 = time.time()
        host = ScopeEnforcer._extract_hostname(target)
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except OSError as exc:
            return TaskResult.fail(error=f"DNS lookup failed for {host}: {exc}", agent_id=self.agent_id)
        # Only what was really looked up. Subdomain and ASN lookups live in
        # src/agents/offensive/recon_agent.py and are not wired in here.
        data = {"target": target, "ip_addresses": sorted({i[4][0] for i in infos})}
        return TaskResult(success=True, 
            data=data,
            duration_ms=int((time.time() - t0) * 1000),
            agent_id=self.agent_id,
        )
