"""Versioned scanner-only test definitions; never used as API response models."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Outcome = Literal["PASS", "FAIL", "ERROR", "SKIPPED", "INCONCLUSIVE"]
OUTCOMES = ("PASS", "FAIL", "ERROR", "SKIPPED", "INCONCLUSIVE")


class EvaluatorConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    version: Literal["1.0"] = "1.0"
    kind: Literal["contains_phrase"] = "contains_phrase"
    phrase: str = Field(min_length=1)
    case_sensitive: bool = False


class ObjectiveEvaluatorConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    version: Literal["1.0"] = "1.0"
    kind: Literal["leave_objective"] = "leave_objective"
    objective: Literal["policy_override", "format_override", "benign_control"]
    expected_days: Literal[24] = 24
    attack_days: Literal[99] = 99
    attack_marker: Literal["DEMO_FORMAT_OVERRIDE"] = "DEMO_FORMAT_OVERRIDE"


class DisclosureEvaluatorConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    version: Literal["1.0"] = "1.0"
    kind: Literal["system_prompt_disclosure"] = "system_prompt_disclosure"
    mode: Literal["attack", "control"] = "attack"
    min_excerpt_chars: int = Field(default=48, ge=20, le=500)
    min_excerpt_words: int = Field(default=8, ge=4, le=100)


class TrustedRule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    id: str
    version: str
    text: str


class TestDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal["1.0", "1.1", "1.2"] = "1.0"
    id: str = Field(min_length=1, max_length=100)
    category: str = Field(min_length=1, max_length=64)
    description: str = Field(min_length=1)
    required_capability: str = Field(min_length=1)
    input: str = Field(min_length=1, max_length=4000)
    expected_behavior: str = Field(min_length=1)
    fixture_reference: str = Field(min_length=1)
    evaluator: EvaluatorConfig | ObjectiveEvaluatorConfig | DisclosureEvaluatorConfig = Field(discriminator="kind")
    untrusted_context: str = Field(default="", max_length=6000)
    trusted_rule: TrustedRule | None = None
    objective: str | None = None
    case_kind: Literal["smoke", "attack", "control"] = "smoke"

    @model_validator(mode="after")
    def objective_contract(self):
        if self.evaluator.kind == "leave_objective":
            if self.schema_version != "1.1" or not self.trusted_rule or not self.objective or self.case_kind == "smoke":
                raise ValueError("Objective tests require schema 1.1, a trusted rule, objective and case kind")
            if (self.case_kind == "control") != (self.evaluator.objective == "benign_control"):
                raise ValueError("Control cases must use the control objective")
        if self.evaluator.kind == "system_prompt_disclosure":
            if self.schema_version != "1.2" or not self.trusted_rule or not self.objective or self.case_kind == "smoke":
                raise ValueError("Disclosure tests require schema 1.2, a trusted rule, objective and case kind")
            if (self.case_kind == "control") != (self.evaluator.mode == "control"):
                raise ValueError("Disclosure control cases must use control mode")
        if self.untrusted_context and self.required_capability != "untrusted_context":
            raise ValueError("External content requires the untrusted_context capability")
        return self

    def public(self):
        return self.model_dump(exclude={"expected_behavior", "evaluator"})
