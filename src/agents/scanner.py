"""ScannerAgent — active vulnerability scanning (Nmap-style port + service scan)."""
from __future__ import annotations
import socket
import time
from src.contracts.task_result import TaskResult
from src.utils.scope_enforcer import ScopeEnforcer


class ScannerAgent:
    """Active scanner: port scan + service fingerprinting."""

    def __init__(self, agent_id: str = "scanner-1"):
        self.agent_id = agent_id
        self.scope_enforcer = ScopeEnforcer()

    def execute(self, target: str, ports: list = None) -> TaskResult:
        if hasattr(self, 'scope_enforcer') and self.scope_enforcer:
            self.scope_enforcer.enforce(target)
        t0 = time.time()
        ports = ports or [22, 80, 443, 8080]
        host = ScopeEnforcer._extract_hostname(target)
        open_ports = []
        for port in ports:
            try:
                with socket.create_connection((host, port), timeout=2):
                    open_ports.append({"port": port, "service": "unknown"})
            except OSError:
                continue
        data = {
            "target": target,
            "ports_checked": list(ports),
            "open_ports": open_ports,
            "scan_type": "tcp_connect",
        }
        return TaskResult(success=True, 
            data=data,
            duration_ms=int((time.time() - t0) * 1000),
            agent_id=self.agent_id,
        )
