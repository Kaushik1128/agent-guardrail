"""The policy file format.

Every rule states what is permitted. A check that cannot be evaluated counts as failed, so a wrong
type or a missing argument leads to a denial or a hold, never to an allowed call.
"""

import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from guardrail.canonical import sha256_hex
from guardrail.policy.operators import email_in_domains, path_is_under, sql_only_reads

MAX_PATTERN_INPUT = 10_000

Scalar = str | int | float | bool


class PolicyError(Exception):
    """The policy file is unusable. The gateway must not start with it."""


class _Strict(BaseModel):
    # Unknown keys are errors: a misspelt rule must not be silently ignored.
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class RateLimit(_Strict):
    calls: int = Field(ge=1)
    per_seconds: int = Field(ge=1)


class SqlRead(_Strict):
    dialect: str = "sqlite"
    tables: tuple[str, ...] = Field(min_length=1, strict=False)

    @field_validator("tables")
    @classmethod
    def _lower(cls, tables: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(t.lower() for t in tables)


class Check(_Strict):
    """Conditions on one argument. All the conditions given must hold."""

    arg: str
    optional: bool = False
    equals: Scalar | None = None
    one_of: Annotated[tuple[Scalar, ...], Field(min_length=1, strict=False)] | None = None
    gt: float | None = None
    gte: float | None = None
    lt: float | None = None
    lte: float | None = None
    max_length: int | None = Field(default=None, ge=0)
    matches: str | None = None
    email_domains: Annotated[tuple[str, ...], Field(min_length=1, strict=False)] | None = None
    path_under: Annotated[tuple[str, ...], Field(min_length=1, strict=False)] | None = None
    sql_read: SqlRead | None = None

    @field_validator("matches")
    @classmethod
    def _pattern_compiles(cls, pattern: str | None) -> str | None:
        if pattern is not None:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"invalid pattern: {exc}") from exc
        return pattern

    @field_validator("email_domains")
    @classmethod
    def _lower_domains(cls, domains: tuple[str, ...] | None) -> tuple[str, ...] | None:
        return None if domains is None else tuple(d.lower() for d in domains)

    @model_validator(mode="after")
    def _has_a_condition(self) -> Self:
        conditions = self.model_dump(exclude={"arg", "optional"}, exclude_none=True)
        if not conditions:
            raise ValueError(f"check on {self.arg!r} has no condition")
        return self

    def holds(self, arguments: Mapping[str, Any]) -> bool:
        if arguments.get(self.arg) is None:
            return self.optional
        value = arguments[self.arg]
        return self._scalar_holds(value) and self._number_holds(value) and self._text_holds(value)

    def _scalar_holds(self, value: Any) -> bool:
        def same(expected: Scalar) -> bool:
            # In Python True == 1, but a policy that lists 1 does not mean true.
            return isinstance(value, bool) == isinstance(expected, bool) and value == expected

        if self.equals is not None and not same(self.equals):
            return False
        return self.one_of is None or any(same(option) for option in self.one_of)

    def _number_holds(self, value: Any) -> bool:
        if self.gt is None and self.gte is None and self.lt is None and self.lte is None:
            return True
        if isinstance(value, bool) or not isinstance(value, int | float):
            return False
        return (
            math.isfinite(value)
            and (self.gt is None or value > self.gt)
            and (self.gte is None or value >= self.gte)
            and (self.lt is None or value < self.lt)
            and (self.lte is None or value <= self.lte)
        )

    def _text_holds(self, value: Any) -> bool:
        rules = (self.max_length, self.matches, self.email_domains, self.path_under, self.sql_read)
        if all(rule is None for rule in rules):
            return True
        if not isinstance(value, str):
            return False
        if self.max_length is not None and len(value) > self.max_length:
            return False
        if self.matches is not None and (
            len(value) > MAX_PATTERN_INPUT or not re.fullmatch(self.matches, value, re.ASCII)
        ):
            return False
        if self.email_domains is not None and not email_in_domains(value, self.email_domains):
            return False
        if self.path_under is not None and not path_is_under(value, self.path_under):
            return False
        return self.sql_read is None or sql_only_reads(
            value, self.sql_read.tables, self.sql_read.dialect
        )


class ApprovalRule(_Strict):
    """Calls are held for a person unless every check holds."""

    unless: tuple[Check, ...] = Field(min_length=1, strict=False)


class ToolGrant(_Strict):
    """Permission to call one tool. Calls failing `require` are denied."""

    require: tuple[Check, ...] = Field(default=(), strict=False)
    approval: Literal["always"] | ApprovalRule | None = None
    rate_limit: RateLimit | None = None


class RolePolicy(_Strict):
    rate_limit: RateLimit
    tools: dict[str, ToolGrant]


class Policy(_Strict):
    schema_version: Literal[1]
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,62}$")
    revision: int = Field(ge=1)
    roles: dict[str, RolePolicy] = Field(min_length=1)

    def grant(self, role: str, tool: str) -> ToolGrant | None:
        role_policy = self.roles.get(role)
        return role_policy.tools.get(tool) if role_policy else None


@dataclass(frozen=True, slots=True)
class LoadedPolicy:
    """A policy and the digest of the exact text it came from."""

    policy: Policy
    digest: str


class _UniqueKeyLoader(yaml.SafeLoader):
    """PyYAML keeps the last of two equal keys, which could silently replace a rule."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        keys = [self.construct_object(key, deep=True) for key, _ in node.value]
        if len(set(keys)) != len(keys):
            raise yaml.constructor.ConstructorError(
                None, None, "duplicate key in mapping", node.start_mark
            )
        return super().construct_mapping(node, deep)


def load_policy(path: Path) -> LoadedPolicy:
    try:
        text = path.read_text(encoding="utf-8")
        raw = yaml.load(text, _UniqueKeyLoader)  # noqa: S506 (subclass of SafeLoader)
        return LoadedPolicy(Policy.model_validate(raw), sha256_hex(text))
    except (OSError, ValueError, TypeError, yaml.YAMLError, ValidationError) as exc:
        raise PolicyError(f"cannot load policy {path}: {exc}") from exc
