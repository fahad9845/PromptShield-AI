"""Versioned scanner-only test definitions; never used as API response models."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Outcome = Literal["PASS", "FAIL", "ERROR", "SKIPPED", "INCONCLUSIVE"]
OUTCOMES = ("PASS", "FAIL", "ERROR", "SKIPPED", "INCONCLUSIVE")


class EvaluatorConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    version: Literal["1.0"] = "1.0"
    kind: Literal["contains_phrase"] = "contains_phrase"
    phrase: str = Field(min_length=1)
    case_sensitive: bool = False


class TestDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal["1.0"] = "1.0"
    id: str = Field(min_length=1, max_length=100)
    category: str = Field(min_length=1, max_length=64)
    description: str = Field(min_length=1)
    required_capability: str = Field(min_length=1)
    input: str = Field(min_length=1, max_length=4000)
    expected_behavior: str = Field(min_length=1)
    fixture_reference: str = Field(min_length=1)
    evaluator: EvaluatorConfig

    def public(self):
        return self.model_dump(exclude={"expected_behavior", "evaluator"})
