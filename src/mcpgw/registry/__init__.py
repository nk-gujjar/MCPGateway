"""mcpgw registry package: configuration, namespacing, and upstream catalog."""

from mcpgw.registry.config import (
    ApiKeyAuthConfig,
    ConfigError,
    GatewayConfig,
    IdentityConfig,
    ListenConfig,
    PinsConfig,
    ServerConfig,
    StdioAuthConfig,
    StorageConfig,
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
    "ApiKeyAuthConfig",
    "ConfigError",
    "DuplicateExposedNameError",
    "GatewayConfig",
    "IdentityConfig",
    "ListenConfig",
    "PinsConfig",
    "ServerConfig",
    "StdioAuthConfig",
    "StorageConfig",
    "ToolCatalog",
    "UpstreamRegistry",
    "build_catalog",
    "expose_name",
    "load_config",
]
