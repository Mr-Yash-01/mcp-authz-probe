"""Check framework: the ``Check`` base class and the global registry.

Concrete checks (PRM-*, ASM-*, TOK-*, ...) live in submodules of this package
and register themselves with ``@register``.
"""

from mcp_authz_probe.checks.base import Check
from mcp_authz_probe.checks.registry import REGISTRY, CheckRegistry, RegistryError, register

# Importing a check module registers its checks. Keep these after the imports above.
from mcp_authz_probe.checks import asm, prm  # noqa: F401  isort: skip

__all__ = ["REGISTRY", "Check", "CheckRegistry", "RegistryError", "register"]
