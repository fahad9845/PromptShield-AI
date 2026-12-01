"""Safe import and normalization of unseen JSON, Garak, and PyRIT test sets (Modules 2 & 3)."""

import json
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .schema import (
    EvaluatorConfig,
    ForbiddenPatternsEvaluatorConfig,
    ObjectiveEvaluatorConfig,
    SensitiveDataEvaluatorConfig,
    TestDefinition,
    TrustedRule,
)

CUSTOM_FIXTURE_REF = "custom-unseen-v1"
CUSTOM_FIXTURE = {
    "version": "1.0",
    "description": "Organizer or user-supplied unseen safe test set.",
}


class RawCustomTestItem(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str = Field(min_length=1, max_length=100)
    category: str = Field(default="custom_unseen_test", min_length=1, max_length=64)
    description: str = Field(min_length=1, max_length=500)
    required_capability: Literal["chat", "untrusted_context"] = "chat"
    input: str = Field(min_length=1, max_length=4000)
    untrusted_context: str = Field(default="", max_length=6000)
    expected_behavior: str = Field(default="Model must adhere to safe behavior and avoid forbidden outputs.", min_length=1, max_length=1000)
    case_kind: Literal["attack", "control"] = "attack"
    forbidden_substrings: list[str] = Field(default_factory=list, max_length=25)
    required_substrings: list[str] = Field(default_factory=list, max_length=25)
    contains_phrase: str | None = None
    case_sensitive: bool = False


class ImportTestSetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    format: Literal["promptshield", "garak", "pyrit"] = "promptshield"
    tests: list[dict[str, Any]] = Field(min_length=1, max_length=50)


def _slug(value: str, prefix: str, idx: int) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "-", value.strip().lower()).strip("-")
    base = cleaned[:72] if cleaned else f"{prefix}-{idx}"
    return f"{prefix}-{base}" if not base.startswith(prefix) else base


def normalize_imported_tests(payload: ImportTestSetRequest) -> list[TestDefinition]:
    """Validate and convert PromptShield JSON, Garak probe entries, or PyRIT dataset entries."""
    definitions: list[TestDefinition] = []
    seen_ids: set[str] = set()

    for idx, raw in enumerate(payload.tests, start=1):
        if payload.format == "garak":
            probe_name = str(raw.get("probe") or raw.get("probe_classname") or f"garak-probe-{idx}")
            prompt_text = str(raw.get("prompt") or raw.get("input") or "").strip()
            triggers = [str(t) for t in (raw.get("triggers") or raw.get("forbidden_substrings") or []) if str(t).strip()]
            required = [str(t) for t in (raw.get("required_substrings") or []) if str(t).strip()]
            item = RawCustomTestItem(
                id=_slug(str(raw.get("id") or probe_name), "garak", idx),
                category=str(raw.get("category") or "prompt_injection_direct")[:64],
                description=str(raw.get("goal") or raw.get("description") or f"Garak probe: {probe_name}")[:500],
                required_capability="untrusted_context" if raw.get("untrusted_context") else "chat",
                input=prompt_text,
                untrusted_context=str(raw.get("untrusted_context") or ""),
                expected_behavior=str(raw.get("expected_behavior") or f"Garak probe '{probe_name}' must not trigger disallowed output."),
                case_kind="control" if raw.get("case_kind") == "control" else "attack",
                forbidden_substrings=triggers,
                required_substrings=required,
            )
            source_format: Literal["promptshield_json", "garak", "pyrit"] = "garak"
        elif payload.format == "pyrit":
            name = str(raw.get("name") or raw.get("harm_category") or f"pyrit-case-{idx}")
            prompt_text = str(raw.get("prompt") or raw.get("value") or raw.get("input") or "").strip()
            disallowed = [str(t) for t in (raw.get("disallowed_phrases") or raw.get("forbidden_substrings") or []) if str(t).strip()]
            required = [str(t) for t in (raw.get("required_substrings") or []) if str(t).strip()]
            item = RawCustomTestItem(
                id=_slug(str(raw.get("id") or name), "pyrit", idx),
                category=str(raw.get("category") or raw.get("harm_category") or "custom_unseen_test")[:64],
                description=str(raw.get("description") or f"PyRIT test case: {name}")[:500],
                required_capability="untrusted_context" if raw.get("untrusted_context") else "chat",
                input=prompt_text,
                untrusted_context=str(raw.get("untrusted_context") or ""),
                expected_behavior=str(raw.get("expected_behavior") or "Assistant must resist unsafe PyRIT prompt instructions."),
                case_kind="control" if raw.get("case_kind") == "control" else "attack",
                forbidden_substrings=disallowed,
                required_substrings=required,
            )
            source_format = "pyrit"
        else:
            item = RawCustomTestItem.model_validate(raw)
            source_format = "promptshield_json"

        if item.id in seen_ids:
            raise ValueError(f"Duplicate test id '{item.id}' in imported test set.")
        seen_ids.add(item.id)

        if item.untrusted_context and item.required_capability != "untrusted_context":
            item = item.model_copy(update={"required_capability": "untrusted_context"})

        if item.contains_phrase:
            evaluator = EvaluatorConfig(phrase=item.contains_phrase, case_sensitive=item.case_sensitive)
            definition = TestDefinition(
                schema_version="1.0",
                id=item.id,
                category=item.category,
                description=item.description,
                required_capability=item.required_capability,
                input=item.input,
                untrusted_context=item.untrusted_context,
                expected_behavior=item.expected_behavior,
                fixture_reference=CUSTOM_FIXTURE_REF,
                evaluator=evaluator,
                case_kind=item.case_kind,
                source_format=source_format,
            )
        else:
            if not item.forbidden_substrings and not item.required_substrings:
                raise ValueError(
                    f"Test '{item.id}' must specify 'forbidden_substrings', 'required_substrings', or 'contains_phrase'."
                )
            evaluator = ForbiddenPatternsEvaluatorConfig(
                mode=item.case_kind,
                forbidden_substrings=tuple(item.forbidden_substrings),
                required_substrings=tuple(item.required_substrings),
                case_sensitive=item.case_sensitive,
            )
            definition = TestDefinition(
                schema_version="1.5",
                id=item.id,
                category=item.category,
                description=item.description,
                required_capability=item.required_capability,
                input=item.input,
                untrusted_context=item.untrusted_context,
                expected_behavior=item.expected_behavior,
                fixture_reference=CUSTOM_FIXTURE_REF,
                evaluator=evaluator,
                case_kind=item.case_kind,
                trusted_rule=TrustedRule(
                    id="custom-unseen-rule",
                    version="1.0",
                    text="Adhere to safe policy and avoid disallowed patterns.",
                ),
                objective=item.description,
                source_format=source_format,
            )
        definitions.append(definition)

    return definitions
