"""mcpgw registry package: configuration, namespacing, and upstream catalog."""

from mcpgw.registry.config import (
    ConfigError,
    GatewayConfig,
    ListenConfig,
    PinsConfig,
    ServerConfig,
    load_config,
)
from mcpgw.registry.namespacing import (
    DuplicateExposedNameError,
    ToolCatalog,
    build_catalog,
    expose_name,
)
from mcpgw.registry.registry import UpstreamRegistry

__all__ = [
    "ConfigError",
    "DuplicateExposedNameError",
    "GatewayConfig",
    "ListenConfig",
    "PinsConfig",
    "ServerConfig",
    "ToolCatalog",
    "UpstreamRegistry",
    "build_catalog",
    "expose_name",
    "load_config",
]
