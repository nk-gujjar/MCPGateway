"""Gateway configuration models and YAML loader."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from mcpgw.identity.auth import normalize_key_hash

ALIAS_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{0,30}$")
_ENV_PLACEHOLDER_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def _expand_env_vars(value: Any, *, source: Path) -> Any:
    """Recursively expand ``${VAR}`` and ``${VAR:-default}`` placeholders in YAML values."""
    if isinstance(value, str):

        def _replace(match: re.Match[str]) -> str:
            var_name = match.group(1)
            default_val = match.group(2)
            env_val = os.environ.get(var_name)
            if env_val is not None and env_val != "":
                return env_val
            if default_val is not None:
                return default_val
            raise ConfigError(
                f"Missing required environment variable '{var_name}' referenced in {source}"
            )

        return _ENV_PLACEHOLDER_PATTERN.sub(_replace, value)
    if isinstance(value, list):
        return [_expand_env_vars(item, source=source) for item in value]
    if isinstance(value, dict):
        return {k: _expand_env_vars(v, source=source) for k, v in value.items()}
    return value


class ConfigError(ValueError):
    """Raised when a gateway configuration file cannot be parsed or validated."""


class ListenConfig(BaseModel):
    """Inbound HTTP listen configuration."""

    model_config = ConfigDict(extra="forbid")

    host: str = "127.0.0.1"
    port: int = Field(default=8787, ge=1, le=65535)
    stateless_http: bool = False
    json_response: bool = False


class PinsConfig(BaseModel):
    """Tool pinning & refresh configuration block."""

    model_config = ConfigDict(extra="forbid")

    first_seen: Literal["tofu", "hold"] = "tofu"
    refresh_interval_s: float | None = Field(default=None, gt=0)
    quarantine_severity: Literal["low", "medium", "high", "critical"] | None = "high"


class RunsConfig(BaseModel):
    """Run-scoped provenance & idle-window binding configuration."""

    model_config = ConfigDict(extra="forbid")

    idle_window_s: float = Field(default=900.0, gt=0)
    ttl_s: float = Field(default=86_400.0, gt=0)
    max_fingerprints: int = Field(default=50_000, gt=0)
    shingle_threshold: float = Field(default=0.2, gt=0, le=1.0)
    fragment_buffer_enabled: bool = True
    fragment_buffer_calls: int = Field(default=8, gt=0)
    fragment_buffer_chars: int = Field(default=4096, gt=0)


class InspectionConfig(BaseModel):
    """Configuration for argument, result, and optional semantic judge inspectors."""

    model_config = ConfigDict(extra="forbid")

    max_arg_chars: int = Field(default=16_384, gt=0)
    max_result_chars: int = Field(default=32_768, gt=0)
    on_injection: Literal["pass", "redact", "truncate", "quarantine_result"] = "pass"
    on_secret: Literal["pass", "redact", "truncate", "quarantine_result"] = "redact"
    on_oversize: Literal["pass", "redact", "truncate", "quarantine_result"] = "truncate"
    semantic_judge_enabled: bool = False
    semantic_judge_endpoint: str | None = None
    semantic_judge_model: str = "gpt-4o-mini"
    semantic_judge_api_key_env: str = "OPENAI_API_KEY"
    semantic_judge_threshold: float = Field(default=0.75, ge=0.0, le=1.0)
    semantic_judge_action: Literal["audit", "ask", "deny"] = "ask"
    semantic_judge_timeout_s: float = Field(default=5.0, gt=0)
    semantic_judge_ssrf_protection: bool = True
    semantic_judge_allow_private_networks: bool = False
    semantic_judge_allow_loopback: bool = False


class FailureModesConfig(BaseModel):
    """Fail-closed / fail-open policy per server trust tier."""

    model_config = ConfigDict(extra="forbid")

    high: Literal["closed", "open"] = "closed"
    medium: Literal["closed", "open"] = "closed"
    low: Literal["closed", "open"] = "open"


class ApprovalsConfig(BaseModel):
    """Human-in-the-loop approval and webhook settings."""

    model_config = ConfigDict(extra="forbid")

    ttl_s: float = Field(default=300.0, gt=0)
    webhook_url: str | None = None
    webhook_timeout_s: float = Field(default=5.0, gt=0)
    webhook_max_retries: int = Field(default=2, ge=0)


class ResilienceConfig(BaseModel):
    """Circuit-breaker, retry, and active health-check configuration."""

    model_config = ConfigDict(extra="forbid")

    failure_threshold: int = Field(default=5, gt=0)
    failure_window_s: float = Field(default=30.0, gt=0)
    recovery_timeout_s: float = Field(default=20.0, gt=0)
    max_retries: int = Field(default=2, ge=0)
    retry_backoff_s: float = Field(default=0.05, gt=0)
    count_tool_errors: bool = True
    health_check_interval_s: float = Field(default=5.0, gt=0)


class CheckpointAnchorConfig(BaseModel):
    """External checkpoint anchor target preventing post-checkpoint tail truncation."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["file", "webhook", "s3_object_lock"]
    path: str | None = None
    url: str | None = None
    secret_env: str | None = None
    bucket: str | None = None
    prefix: str = "mcpgw/checkpoints"
    region: str | None = None
    object_lock_mode: Literal["GOVERNANCE", "COMPLIANCE"] = "GOVERNANCE"
    retain_days: int = Field(default=365, ge=1)
    ssrf_protection: bool = True
    allow_private_networks: bool = False
    allow_loopback: bool = False

    @model_validator(mode="after")
    def _validate_anchor_fields(self) -> CheckpointAnchorConfig:
        if self.type == "file" and not (self.path and self.path.strip()):
            raise ValueError("checkpoint anchor type='file' requires 'path'")
        if self.type == "webhook" and not (self.url and self.url.strip()):
            raise ValueError("checkpoint anchor type='webhook' requires 'url'")
        if self.type == "s3_object_lock" and not (self.bucket and self.bucket.strip()):
            raise ValueError("checkpoint anchor type='s3_object_lock' requires 'bucket'")
        return self


class EvidenceConfig(BaseModel):
    """Evidence checkpoint signing, external anchoring, and retention configuration."""

    model_config = ConfigDict(extra="forbid")

    checkpoint_every_n: int = Field(default=100, gt=0)
    checkpoint_interval_s: float = Field(default=60.0, gt=0)
    signing_key_path: str | None = None
    signing_key_id: str | None = None
    signing_passphrase_env: str | None = None
    checkpoint_anchors: list[CheckpointAnchorConfig] = Field(default_factory=list)
    retention_days: int | None = Field(default=None, ge=1)


class ObservabilityConfig(BaseModel):
    """OpenTelemetry and Langfuse telemetry configuration."""

    model_config = ConfigDict(extra="forbid")

    otel_enabled: bool = True
    service_name: str = "mcpgw"
    langfuse_enabled: bool = False
    langfuse_host: str | None = None
    langfuse_base_url_env: str = "LANGFUSE_BASE_URL"
    langfuse_public_key_env: str = "LANGFUSE_PUBLIC_KEY"
    langfuse_secret_key_env: str = "LANGFUSE_SECRET_KEY"
    batch_size: int = Field(default=20, gt=0)
    flush_interval_s: float = Field(default=5.0, gt=0)


class OAuthConfig(BaseModel):
    """OAuth 2.1 JWT resource-server validation configuration."""

    model_config = ConfigDict(extra="forbid")

    audience: str
    issuer: str | None = None
    jwks_url: str | None = None
    jwks_static: dict[str, Any] | None = None
    allowed_algorithms: list[str] = Field(default_factory=lambda: ["RS256", "ES256", "EdDSA"])
    groups_claim: str = "groups"
    default_groups: list[str] = Field(default_factory=list)
    jwks_cache_ttl_s: float = Field(default=300.0, gt=0)


class ControlConfig(BaseModel):
    """Run-token issuance and Admin API / UI configuration."""

    model_config = ConfigDict(extra="forbid")

    run_token_ttl_s: float = Field(default=900.0, gt=0)
    run_token_secret_env: str = "MCPGW_RUN_TOKEN_SECRET"
    admin_enabled: bool = True
    admin_approvals_enabled: bool = True
    admin_identities: list[str] = Field(default_factory=list)
    admin_groups: list[str] = Field(default_factory=lambda: ["admins", "engineers"])


class CredentialsConfig(BaseModel):
    """Envelope-encrypted credential broker configuration."""

    model_config = ConfigDict(extra="forbid")

    kek_env: str = "MCPGW_KEK"
    default_key_id: str = "kek-v1"


class RedisConfig(BaseModel):
    """Optional Redis configuration for multi-replica runs and rate counters."""

    model_config = ConfigDict(extra="forbid")

    url: str = "redis://127.0.0.1:6379/0"
    key_prefix: str = "mcpgw"


class StorageConfig(BaseModel):
    """Storage configuration block (SQLite default or Postgres SQLAlchemy URL)."""

    model_config = ConfigDict(extra="forbid")

    url: str = "sqlite:///./mcpgw.db"
    redis: RedisConfig | None = None


class StdioAuthConfig(BaseModel):
    """Identity authentication config for stdio deployments."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["stdio_config"]


class ApiKeyAuthConfig(BaseModel):
    """API key authentication config with rotation, expiry, and revocation support."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["api_key"]
    key_hash: str
    key_id: str | None = None
    secondary_key_hashes: list[str] = Field(default_factory=list)
    expires_at: str | None = None
    revoked: bool = False

    @field_validator("key_hash")
    @classmethod
    def _validate_key_hash(cls, value: str) -> str:
        return f"sha256:{normalize_key_hash(value)}"

    @field_validator("secondary_key_hashes")
    @classmethod
    def _validate_secondary_hashes(cls, values: list[str]) -> list[str]:
        return [f"sha256:{normalize_key_hash(v)}" for v in values]


AuthConfig = Annotated[StdioAuthConfig | ApiKeyAuthConfig, Field(discriminator="type")]


class IdentityConfig(BaseModel):
    """Identity, group, and role membership entry."""

    model_config = ConfigDict(extra="forbid")

    id: str
    groups: list[str] = Field(default_factory=list)
    roles: list[str] = Field(default_factory=list)
    auth: AuthConfig

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Identity id must not be empty")
        return stripped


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
    headers: dict[str, str] = Field(default_factory=dict)
    headers_env: dict[str, str] = Field(default_factory=dict)
    allow_redirects: bool = True
    max_redirects: int = Field(default=3, ge=0, le=10)
    ssrf_protection: bool = True
    allow_private_networks: bool = False
    allow_loopback: bool | None = None
    verify_tls: bool = True
    ca_bundle_path: str | None = None
    tls_pin_sha256: str | None = None
    allow_sampling: bool = False
    allow_elicitation: bool = False

    @field_validator("headers", "headers_env")
    @classmethod
    def _validate_headers_map(cls, value: dict[str, str]) -> dict[str, str]:
        cleaned: dict[str, str] = {}
        for k, v in value.items():
            name = k.strip()
            val = v.strip()
            if not name or any(ch in name for ch in "\r\n:"):
                raise ValueError(f"Invalid HTTP header name: {k!r}")
            if not val or any(ch in val for ch in "\r\n"):
                raise ValueError(f"Invalid value for HTTP header '{name}'")
            cleaned[name] = val
        return cleaned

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
    storage: StorageConfig = Field(default_factory=StorageConfig)
    identities: list[IdentityConfig] = Field(default_factory=list)
    policy_file: str | None = None
    pins: PinsConfig | None = None
    runs: RunsConfig | None = None
    inspection: InspectionConfig | None = None
    failure_modes: FailureModesConfig | None = None
    approvals: ApprovalsConfig | None = None
    resilience: ResilienceConfig | None = None
    evidence: EvidenceConfig | None = None
    observability: ObservabilityConfig | None = None
    oauth: OAuthConfig | None = None
    control: ControlConfig | None = None
    credentials: CredentialsConfig | None = None
    policy_hot_reload: bool = True
    policy_reload_interval_s: float = Field(default=5.0, gt=0)

    @model_validator(mode="after")
    def _validate_unique_aliases_and_identities(self) -> GatewayConfig:
        seen_aliases: set[str] = set()
        for server in self.servers:
            if server.alias in seen_aliases:
                raise ValueError(f"Duplicate server alias: '{server.alias}'")
            seen_aliases.add(server.alias)

        seen_ids: set[str] = set()
        stdio_count = 0
        for ident in self.identities:
            if ident.id in seen_ids:
                raise ValueError(f"Duplicate identity id: '{ident.id}'")
            seen_ids.add(ident.id)
            if ident.auth.type == "stdio_config":
                stdio_count += 1
                if stdio_count > 1:
                    raise ValueError("At most one identity may use auth.type='stdio_config'")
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

    expanded = _expand_env_vars(data, source=path)
    try:
        return GatewayConfig.model_validate(expanded)
    except Exception as exc:
        raise ConfigError(f"Invalid configuration in {path}: {exc}") from exc
