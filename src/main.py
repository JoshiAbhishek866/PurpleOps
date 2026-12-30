"""
PurpleOps - Autonomous Purple Teaming Platform
=================================================
FastAPI application entry point.

Architecture:
  - CoordinatorAgent: Supervisor that orchestrates Red/Blue agents
  - AgentRegistry: AWS Bedrock AgentCore registry for agent versioning
  - RedAgent: Offensive LangChain agent (Bedrock-powered)
  - BlueAgent: Defensive LangChain agent (Bedrock-powered)
"""

from datetime import datetime, timezone
from typing import Optional

from fastapi import Depends, FastAPI, HTTPException

from src.core.agent_registry import AgentRegistry, register_sentinel_agents
from src.routes.campaigns import router as campaigns_router
from src.routes.security import router as security_router
from src.utils.auth_middleware import require_admin
from src.utils.logger import setup_logger

logger = setup_logger(__name__)

app = FastAPI(
    title="PurpleOps",
    description="Autonomous Purple Teaming Platform — Attack to Defend. Autonomously.",
    version="2.0.0",
)

# ── Singletons ───────────────────────────────────────────────────────────────
registry = AgentRegistry()


# ── Startup ──────────────────────────────────────────────────────────────────

@app.on_event("startup")
async def startup_event():
    """Register all agents in the registry on startup."""
    logger.info("[STARTUP] Registering PurpleOps agents in registry...")
    try:
        results = await register_sentinel_agents(registry)
        logger.info(f"[STARTUP] ✅ Registered {len(results)} agents")
    except Exception as e:
        logger.warning(f"[STARTUP] Agent registration skipped: {e}")


# ── Routes ───────────────────────────────────────────────────────────────────

@app.get("/")
def root():
    return {
        "service": "PurpleOps",
        "tagline": "Attack to Defend. Autonomously.",
        "version": "2.0.0",
        "status": "operational",
        "architecture": {
            "coordinator": "Central Supervisor Agent (LangGraph pattern)",
            "red_agent": "Offensive AI (Bedrock Claude 3.5 Sonnet)",
            "blue_agent": "Defensive AI (Bedrock Claude 3.5 Sonnet)",
            "registry": "AWS Bedrock AgentCore Registry",
        },
    }


# ── Registry Routes ──────────────────────────────────────────────────────────

@app.get("/registry/agents")
async def list_registry_agents(agent_type: Optional[str] = None, capability: Optional[str] = None):
    """
    List all agents in the PurpleOps registry.
    Equivalent to browsing Docker Hub for cybersecurity agents.
    """
    try:
        agents = await registry.list_agents(agent_type=agent_type, capability=capability)
        return {
            "total": len(agents),
            "agents": agents,
            "registry": "AWS Bedrock AgentCore + DynamoDB",
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/registry/agents/{agent_id}")
async def get_registry_agent(agent_id: str, version: str = "latest"):
    """
    Pull an agent manifest from the registry.
    Equivalent to `docker pull sentinel-red-agent:latest`.
    """
    try:
        manifest = await registry.pull_agent(agent_id, version)
        if not manifest:
            raise HTTPException(status_code=404, detail=f"Agent {agent_id}:{version} not found")
        return manifest
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/registry/agents/{agent_id}/deprecate")
async def deprecate_registry_agent(agent_id: str, version: str, admin: dict = Depends(require_admin)):
    """Deprecate an agent version in the registry."""
    try:
        success = await registry.deprecate_agent(agent_id, version)
        if not success:
            raise HTTPException(status_code=404, detail="Agent not found")
        return {"status": "deprecated", "agent_id": agent_id, "version": version}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ── Health ───────────────────────────────────────────────────────────────────

@app.get("/health")
def health_check():
    """Liveness only. It says the API process is up, not that AWS or the LLM is reachable."""
    return {
        "status": "healthy",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "components": {"api": "up"},
    }


@app.get("/api/health")
def api_health_check():
    return {"status": "OK"}


# ── Routers ──────────────────────────────────────────────────────────────────
# Only routers that require a login are mounted. blog, clients, content, seo,
# uploads, notifications, demo_requests and architecture have no auth checks
# yet, so mounting them would let anyone edit or delete data.

app.include_router(campaigns_router, prefix="/api/v1")
app.include_router(campaigns_router)  # old un-prefixed paths, same handlers
app.include_router(security_router, prefix="/api/security")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
