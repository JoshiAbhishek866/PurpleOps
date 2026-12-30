"""CredentialTestingAgent — credential stuffing / weak-password detection."""
from __future__ import annotations
from src.contracts.task_result import TaskResult
from src.utils.scope_enforcer import ScopeEnforcer


class CredentialTestingAgent:
    """Credential testing: detects weak/default/compromised credentials."""

    def __init__(self, agent_id: str = "credential-testing-1"):
        self.agent_id = agent_id
        self.scope_enforcer = ScopeEnforcer()

    def execute(self, target: str, username: str = "admin") -> TaskResult:
        if hasattr(self, 'scope_enforcer') and self.scope_enforcer:
            self.scope_enforcer.enforce(target)
        # Used to report "nothing found" without checking anything.
        return TaskResult.fail(error="Credential testing is not built. Nothing was tested.", agent_id=self.agent_id)
