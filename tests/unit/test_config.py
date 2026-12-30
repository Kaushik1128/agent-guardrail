from pathlib import Path

import pytest

from guardrail.config import ConfigError, load_settings

ENV = {
    "GUARDRAIL_CONFIG": "config/gateway.yaml",
    "GUARDRAIL_KEY_SUPPORT_BOT": "a" * 16,
    "GUARDRAIL_KEY_REPORT_BOT": "b" * 16,
    "DESK_KEY": "c" * 16,
    "GUARDRAIL_DATABASE_URL": "postgresql://unused",
}


def test_loads_the_shipped_config() -> None:
    settings = load_settings(ENV)
    assert [a.id for a in settings.agents] == ["support-bot", "report-bot"]
    assert settings.secret("DESK_KEY") == "c" * 16


def test_secrets_are_not_printed() -> None:
    assert "a" * 16 not in repr(load_settings(ENV))


@pytest.mark.parametrize(
    "change",
    [
        {"DESK_KEY": ""},
        {"GUARDRAIL_DATABASE_URL": ""},
        {"DESK_KEY": "short"},
        {"GUARDRAIL_KEY_REPORT_BOT": "a" * 16},
        {"GUARDRAIL_CONFIG": "missing.yaml"},
    ],
)
def test_refuses_unsafe_settings(change: dict[str, str]) -> None:
    with pytest.raises(ConfigError):
        load_settings(ENV | change)


@pytest.mark.parametrize("text", ["", "agents: []", "agents: [", "surprise: 1"])
def test_refuses_malformed_file(tmp_path: Path, text: str) -> None:
    path = tmp_path / "gateway.yaml"
    path.write_text(text)
    with pytest.raises(ConfigError):
        load_settings(ENV | {"GUARDRAIL_CONFIG": str(path)})
