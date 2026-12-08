"""The policy file. Anything not listed is denied; a policy that does not validate
stops the proxy from starting."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from pydantic import BaseModel, ConfigDict, Field, field_validator


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ResourceRule(_Strict):
    arg: str
    kind: Literal["path", "host", "name", "url"]
    allow: list[str] = Field(min_length=1)


class GrantSpec(_Strict):
    audience: str
    scopes: list[str] = Field(min_length=1)
    ttl_s: int = Field(default=300, gt=0, le=900)
    single_use: bool = False
    bind_resource: bool = True


class Budget(_Strict):
    calls_per_minute: int | None = Field(default=None, gt=0)
    total_calls: int | None = Field(default=None, gt=0)
    bytes_out: int | None = Field(default=None, gt=0)


class ToolRule(_Strict):
    args_schema: dict | None = None
    resource: ResourceRule | None = None
    grant: GrantSpec | None = None
    secret: str | None = None  # name in the secret store, injected for upstreams that need it
    approval: bool = False
    budget: Budget = Budget()
    # A sink sends its arguments somewhere outside: refuse calls that carry data an
    # earlier tool result returned to the same session (the data-flow guard, #98).
    sink: bool = False

    @field_validator("args_schema")
    @classmethod
    def _schema_is_valid(cls, v: dict | None) -> dict | None:
        if v is not None:
            try:
                Draft202012Validator.check_schema(v)
            except SchemaError as e:
                raise ValueError(f"invalid args_schema: {e.message}") from None
        return v


class Role(_Strict):
    tools: dict[str, ToolRule]
    budget: Budget = Budget()


class Policy(_Strict):
    version: Literal[1]
    roles: dict[str, Role] = Field(min_length=1)


def load_policy(path: str | Path) -> Policy:
    return Policy.model_validate(yaml.safe_load(Path(path).read_text()))
