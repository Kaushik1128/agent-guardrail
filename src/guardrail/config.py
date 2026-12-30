"""Gateway configuration: a YAML file for topology, environment variables for secrets."""

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, SecretStr, model_validator

MIN_KEY_LENGTH = 16


class ConfigError(Exception):
    """The gateway cannot start safely with this configuration."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class AgentConfig(_Strict):
    """An agent identity. The role decides what the policy grants it."""

    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,62}$")
    role: str
    key_env: str


class UpstreamConfig(_Strict):
    """A tool server behind the gateway. Its tools are exposed as `<name>.<tool>`."""

    name: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,30}$")
    url: str
    url_env: str | None = None
    key_env: str | None = None
    timeout_seconds: float = Field(default=30.0, gt=0)


class GatewayFile(_Strict):
    policy: Path
    tool_lock: Path
    agents: list[AgentConfig] = Field(min_length=1)
    upstreams: list[UpstreamConfig] = Field(min_length=1)

    @model_validator(mode="after")
    def _names_are_unique(self) -> Self:
        for label, names in (
            ("agent id", [a.id for a in self.agents]),
            ("upstream name", [u.name for u in self.upstreams]),
        ):
            if len(set(names)) != len(names):
                raise ValueError(f"duplicate {label}")
        return self


class Settings(_Strict):
    """Everything the gateway needs, with secrets resolved."""

    policy_path: Path
    tool_lock_path: Path
    agents: tuple[AgentConfig, ...]
    upstreams: tuple[UpstreamConfig, ...]
    secrets: Mapping[str, SecretStr]
    allowed_hosts: tuple[str, ...]
    database_url: SecretStr

    def secret(self, env_name: str) -> str:
        return self.secrets[env_name].get_secret_value()


def _require_secret(env: Mapping[str, str], name: str) -> SecretStr:
    value = env.get(name, "")
    if len(value) < MIN_KEY_LENGTH:
        raise ConfigError(f"{name} must be set to at least {MIN_KEY_LENGTH} characters")
    return SecretStr(value)


def load_settings(env: Mapping[str, str] | None = None) -> Settings:
    """Read the config file and resolve secrets, refusing to start if anything is missing."""
    env = os.environ if env is None else env
    path = Path(env.get("GUARDRAIL_CONFIG", "config/gateway.yaml"))
    try:
        parsed = GatewayFile.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    except (OSError, yaml.YAMLError, ValueError) as exc:
        raise ConfigError(f"cannot load {path}: {exc}") from exc

    names = [a.key_env for a in parsed.agents]
    names += [u.key_env for u in parsed.upstreams if u.key_env]
    secrets = {name: _require_secret(env, name) for name in names}
    agent_keys = [secrets[a.key_env].get_secret_value() for a in parsed.agents]
    if len(set(agent_keys)) != len(agent_keys):
        raise ConfigError("two agents share the same key")

    upstreams = tuple(
        u.model_copy(update={"url": env[u.url_env]}) if u.url_env and env.get(u.url_env) else u
        for u in parsed.upstreams
    )
    hosts = env.get("GUARDRAIL_ALLOWED_HOSTS", "127.0.0.1:*,localhost:*")
    database_url = env.get("GUARDRAIL_DATABASE_URL", "")
    if not database_url:
        raise ConfigError("GUARDRAIL_DATABASE_URL must be set")
    # Paths in the file are relative to the file, so the working directory does not matter.
    return Settings(
        policy_path=path.parent / parsed.policy,
        tool_lock_path=path.parent / parsed.tool_lock,
        agents=tuple(parsed.agents),
        upstreams=upstreams,
        secrets=secrets,
        allowed_hosts=tuple(h.strip() for h in hosts.split(",") if h.strip()),
        database_url=SecretStr(database_url),
    )
