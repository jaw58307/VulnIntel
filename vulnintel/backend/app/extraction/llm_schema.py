from typing import Literal

from pydantic import BaseModel, Field

NotStated = Literal["not stated"]


class LLMExtraction(BaseModel):
    affected_os: list[str] | NotStated = Field(default="not stated")
    products: list[str] | NotStated = Field(default="not stated")
    affected_versions: list[str] | NotStated = Field(default="not stated")
    component: str | NotStated = Field(default="not stated")
    default_config_affected: bool | NotStated = Field(default="not stated")
    fixed_version: str | NotStated = Field(default="not stated")
    mitigations: list[str] | NotStated = Field(default="not stated")
    confidence: float = Field(ge=0.0, le=1.0)
