"""Check framework: the ``Check`` base class and the global registry.

Concrete checks (PRM-*, ASM-*, TOK-*, ...) live in submodules of this package
and register themselves with ``@register``.
"""

from mcp_authz_probe.checks.base import Check
from mcp_authz_probe.checks.registry import REGISTRY, CheckRegistry, RegistryError, register

__all__ = ["REGISTRY", "Check", "CheckRegistry", "RegistryError", "register"]
