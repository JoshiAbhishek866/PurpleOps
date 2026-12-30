"""ThreatDetectionAgent — runtime threat detection (anomalous behavior)."""
from __future__ import annotations
from src.contracts.task_result import TaskResult


class ThreatDetectionAgent:
    """Threat detection: identifies anomalous runtime behaviors (login bursts, etc.)."""

    def __init__(self, agent_id: str = "threat-detection-1"):
        self.agent_id = agent_id

    def execute(self, telemetry: dict = None) -> TaskResult:
        # Used to report "nothing found" without checking anything.
        return TaskResult.fail(error="Threat detection is not built. Nothing was analysed.", agent_id=self.agent_id)
