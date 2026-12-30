"""The scope check lives in the purpleops package, so the API and the tool share one version."""
from purpleops.scope import ScopeEnforcer, ScopeError

__all__ = ["ScopeEnforcer", "ScopeError"]
