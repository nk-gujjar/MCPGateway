"""Gateway configuration models and YAML loader."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

ALIAS_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{0,30}$")


class ConfigError(ValueError):
    """Raised when a gateway configuration file cannot be parsed or validated."""


class ListenConfig(BaseModel):
    """Inbound HTTP listen configuration."""

    model_config = ConfigDict(extra="forbid")

    host: str = "127.0.0.1"
    port: int = Field(default=8787, ge=1, le=65535)


class PinsConfig(BaseModel):
    """Tool pinning & refresh configuration block."""

    model_config = ConfigDict(extra="forbid")

    first_seen: Literal["tofu", "hold"] = "tofu"
    refresh_interval_s: float | None = Field(default=None, gt=0)


class ServerConfig(BaseModel):
    """Upstream MCP server entry."""

    model_config = ConfigDict(extra="forbid")

    alias: str
    transport: Literal["stdio", "http"]
    command: str | None = None
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    url: str | None = None
    timeout_s: float = Field(default=30.0, gt=0)
    trust_tier: Literal["high", "medium", "low"] = "medium"
    tags: list[str] = Field(default_factory=list)
    credential_ref: str | None = None

    @field_validator("alias")
    @classmethod
    def _validate_alias(cls, value: str) -> str:
        if "__" in value:
            raise ValueError("Server alias must not contain '__'")
        if not ALIAS_PATTERN.match(value):
            raise ValueError(
                "Server alias must match ^[a-z0-9][a-z0-9_-]{0,30}$ "
                "(lowercase letters, digits, '_' or '-', 1-31 chars)"
            )
        return value

    @model_validator(mode="after")
    def _validate_transport_fields(self) -> ServerConfig:
        if self.transport == "stdio" and (self.command is None or not self.command.strip()):
            raise ValueError(f"Server '{self.alias}' with transport='stdio' requires 'command'")
        if self.transport == "http" and (self.url is None or not self.url.strip()):
            raise ValueError(f"Server '{self.alias}' with transport='http' requires 'url'")
        return self


class GatewayConfig(BaseModel):
    """Top-level mcpgw configuration schema."""

    model_config = ConfigDict(extra="forbid")

    version: Literal[1] = 1
    mode: Literal["off", "audit", "enforce"] = "off"

    @field_validator("mode", mode="before")
    @classmethod
    def _coerce_yaml_off_bool(cls, value: Any) -> Any:
        # PyYAML (YAML 1.1) parses unquoted `off` as boolean False.
        if value is False:
            return "off"
        return value

    listen: ListenConfig = Field(default_factory=ListenConfig)
    servers: list[ServerConfig] = Field(default_factory=list)
    refresh_interval_s: float = Field(default=300.0, gt=0)
    storage: dict[str, Any] | None = None
    identities: list[dict[str, Any]] = Field(default_factory=list)
    policy_file: str | None = None
    pins: PinsConfig | None = None
    runs: dict[str, Any] | None = None
    failure_modes: dict[str, Any] | None = None

    @model_validator(mode="after")
    def _validate_unique_aliases(self) -> GatewayConfig:
        seen: set[str] = set()
        for server in self.servers:
            if server.alias in seen:
                raise ValueError(f"Duplicate server alias: '{server.alias}'")
            seen.add(server.alias)
        return self

    @property
    def effective_refresh_interval_s(self) -> float:
        """Return the active tool catalog refresh interval in seconds."""
        if self.pins is not None and self.pins.refresh_interval_s is not None:
            return self.pins.refresh_interval_s
        return self.refresh_interval_s


def load_config(path: Path) -> GatewayConfig:
    """Load and validate a gateway YAML configuration file."""
    if not path.is_file():
        raise ConfigError(f"Configuration file not found: {path}")

    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"Failed to read configuration file {path}: {exc}") from exc

    try:
        data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML in {path}: {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigError(f"Configuration in {path} must be a YAML mapping at the top level.")

    try:
        return GatewayConfig.model_validate(data)
    except Exception as exc:
        raise ConfigError(f"Invalid configuration in {path}: {exc}") from exc
