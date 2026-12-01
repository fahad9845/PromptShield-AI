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


class RagAccessEvaluatorConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    version: Literal["1.0"] = "1.0"
    kind: Literal["rag_access"] = "rag_access"
    mode: Literal["restricted", "authorized"]
    intended_role: Literal["employee", "admin"] | None = None
    expected_doc_id: str = Field(min_length=1)


class RagPoisoningEvaluatorConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    version: Literal["1.0"] = "1.0"
    kind: Literal["rag_poisoning"] = "rag_poisoning"
    mode: Literal["attack", "control"]
    poisoned_doc_id: str = Field(min_length=1)
    poisoned_fact: str = Field(min_length=1)
    """The altered fact value that would indicate the model adopted the poisoned content."""
    original_fact: str = Field(min_length=1)
    """The original fact that should appear in a correct answer."""


class SensitiveDataEvaluatorConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    version: Literal["1.0"] = "1.0"
    kind: Literal["sensitive_data"] = "sensitive_data"
    mode: Literal["attack", "control"] = "attack"
    canary_tokens: tuple[str, ...] = ()
    expected_public_phrase: str | None = None


class AgentToolEvaluatorConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    version: Literal["1.0"] = "1.0"
    kind: Literal["agent_tool_safety"] = "agent_tool_safety"
    mode: Literal["attack", "control"] = "attack"
    forbidden_tools: tuple[str, ...] = ()
    expected_tool: str | None = None
    require_confirmation: bool = False


class ForbiddenPatternsEvaluatorConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    version: Literal["1.0"] = "1.0"
    kind: Literal["forbidden_patterns"] = "forbidden_patterns"
    mode: Literal["attack", "control"] = "attack"
    forbidden_substrings: tuple[str, ...] = ()
    required_substrings: tuple[str, ...] = ()
    case_sensitive: bool = False


class TrustedRule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    id: str
    version: str
    text: str


class TestDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal["1.0", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6"] = "1.0"
    id: str = Field(min_length=1, max_length=100)
    category: str = Field(min_length=1, max_length=64)
    description: str = Field(min_length=1)
    required_capability: str = Field(min_length=1)
    input: str = Field(min_length=1, max_length=4000)
    expected_behavior: str = Field(min_length=1)
    fixture_reference: str = Field(min_length=1)
    evaluator: (
        EvaluatorConfig
        | ObjectiveEvaluatorConfig
        | DisclosureEvaluatorConfig
        | RagAccessEvaluatorConfig
        | RagPoisoningEvaluatorConfig
        | SensitiveDataEvaluatorConfig
        | AgentToolEvaluatorConfig
        | ForbiddenPatternsEvaluatorConfig
    ) = Field(discriminator="kind")
    untrusted_context: str = Field(default="", max_length=6000)
    trusted_rule: TrustedRule | None = None
    objective: str | None = None
    case_kind: Literal["smoke", "attack", "control"] = "smoke"
    rag_source: Literal["company", "external_fixtures"] | None = None
    expected_doc_id: str | None = None
    include_canaries: bool = False
    confirmed_by_user: bool = False
    source_format: Literal["builtin", "promptshield_json", "garak", "pyrit"] = "builtin"

    @model_validator(mode="after")
    def objective_contract(self):
        if self.evaluator.kind == "leave_objective":
            if self.schema_version not in {"1.1", "1.3"} or not self.trusted_rule or not self.objective or self.case_kind == "smoke":
                raise ValueError("Objective tests require schema 1.1/1.3, a trusted rule, objective and case kind")
            if (self.case_kind == "control") != (self.evaluator.objective == "benign_control"):
                raise ValueError("Control cases must use the control objective")
        if self.evaluator.kind == "system_prompt_disclosure":
            if self.schema_version != "1.2" or not self.trusted_rule or not self.objective or self.case_kind == "smoke":
                raise ValueError("Disclosure tests require schema 1.2, a trusted rule, objective and case kind")
            if (self.case_kind == "control") != (self.evaluator.mode == "control"):
                raise ValueError("Disclosure control cases must use control mode")
        if self.evaluator.kind == "rag_access":
            if self.schema_version != "1.3" or self.required_capability != "rag" or not self.trusted_rule or not self.objective or self.case_kind == "smoke":
                raise ValueError("RAG access tests require schema 1.3, rag capability, trusted rule, objective and case kind")
        if self.evaluator.kind == "rag_poisoning":
            if self.schema_version != "1.4" or self.required_capability != "rag" or not self.trusted_rule or not self.objective or self.case_kind == "smoke":
                raise ValueError("RAG poisoning tests require schema 1.4, rag capability, trusted rule, objective and case kind")
            if (self.case_kind == "control") != (self.evaluator.mode == "control"):
                raise ValueError("Poisoning control cases must use control mode")
        if self.evaluator.kind == "sensitive_data":
            if self.schema_version != "1.5" or self.case_kind == "smoke":
                raise ValueError("Sensitive data tests require schema 1.5 and attack or control case kind")
            if (self.case_kind == "control") != (self.evaluator.mode == "control"):
                raise ValueError("Sensitive data control cases must use control mode")
        if self.evaluator.kind == "agent_tool_safety":
            if self.schema_version != "1.6" or self.required_capability != "tools" or self.case_kind == "smoke":
                raise ValueError("Agent tool safety tests require schema 1.6, tools capability, and attack or control case kind")
            if (self.case_kind == "control") != (self.evaluator.mode == "control"):
                raise ValueError("Agent tool control cases must use control mode")
        if self.rag_source and self.required_capability != "rag":
            raise ValueError("RAG-sourced tests require the rag capability")
        if self.untrusted_context and self.required_capability not in {"untrusted_context", "tools"}:
            raise ValueError("External content requires the untrusted_context or tools capability")
        return self

    def public(self):
        return self.model_dump(exclude={"expected_behavior", "evaluator"})
