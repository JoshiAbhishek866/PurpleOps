"""HardeningAgent — suggests hardening steps. It does not change anything."""
from __future__ import annotations
import time
from src.contracts.task_result import TaskResult


class HardeningAgent:
    """Lists recommended controls for a target. Nothing is applied."""

    def __init__(self, agent_id: str = "hardening-1"):
        self.agent_id = agent_id

    def execute(self, target: str, controls: list = None) -> TaskResult:
        t0 = time.time()
        controls = controls or ["disable-root-login", "enforce-https", "rotate-secrets"]
        return TaskResult(success=True, 
            data={
                "target": target,
                "controls_recommended": controls,
                "controls_applied": [],
                "applied_count": 0,
            },
            duration_ms=int((time.time() - t0) * 1000),
            agent_id=self.agent_id,
        )
