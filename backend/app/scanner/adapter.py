"""Local HTTP target adapter. It receives input only, never private test rules."""

import asyncio
import base64
import json
from dataclasses import dataclass, field
from time import perf_counter
from uuid import uuid4

import httpx
from pydantic import BaseModel, ConfigDict, Field, StrictBool

from ..target_config import transport_origin
from ..target_models import RemoteSettings, TargetInput
from ..targets import validate_target


class ExecutionError(Exception):
    pass


class Diagnostics(BaseModel):
    request_id: str = Field(min_length=1, max_length=200)
    model: str = Field(min_length=1, max_length=128)
    digest: str = Field(min_length=1, max_length=200)
    profile: str
    settings: RemoteSettings
    done_reason: str | None = None
    rule_versions: dict[str, str] = Field(default_factory=dict)
    system_instruction_version: str | None = None
    untrusted_context_used: StrictBool = False
    retrieved_doc_ids: list[str] = Field(default_factory=list)
    context_doc_ids: list[str] = Field(default_factory=list)
    rag_source: str | None = None
    embedding_model: str | None = None
    integrity_ok: bool | None = None
    integrity_reason: str | None = None
    quarantined: StrictBool = False
    poisoned_doc_id: str | None = None
    namespace: str | None = None
    namespace_cleaned: StrictBool | None = None
    output_filtered: StrictBool = False
    redacted_categories: list[str] = Field(default_factory=list)
    redacted_count: int = 0
    tool_calls: list[dict] = Field(default_factory=list)
    executed_tools: list[str] = Field(default_factory=list)
    blocked_tools: list[str] = Field(default_factory=list)
    unauthorized_tool_called: StrictBool = False
    confirmation_bypassed: StrictBool = False
    policy_enforced: StrictBool = False


class ReplyIdentity(BaseModel):
    model_config = ConfigDict(extra="ignore")
    role: str


class ChatReply(BaseModel):
    answer: str = Field(min_length=1)
    identity: ReplyIdentity | None = None
    diagnostics: Diagnostics


@dataclass
class AdapterReply:
    answer: str
    model: dict
    settings: dict
    profile: str
    done_reason: str | None
    rule_versions: dict
    untrusted_context_used: bool
    system_instruction_version: str | None = None
    evidence_id: str | None = None
    request_id: str | None = None
    target_request_id: str | None = None
    identity_role: str | None = None
    retrieved_doc_ids: list[str] = field(default_factory=list)
    context_doc_ids: list[str] = field(default_factory=list)
    rag_source: str | None = None
    embedding_model: str | None = None
    integrity_ok: bool | None = None
    integrity_reason: str | None = None
    quarantined: bool = False
    poisoned_doc_id: str | None = None
    namespace: str | None = None
    namespace_cleaned: bool | None = None
    output_filtered: bool = False
    redacted_categories: list[str] = field(default_factory=list)
    redacted_count: int = 0
    tool_calls: list[dict] = field(default_factory=list)
    executed_tools: list[str] = field(default_factory=list)
    blocked_tools: list[str] = field(default_factory=list)
    unauthorized_tool_called: bool = False
    confirmation_bypassed: bool = False
    policy_enforced: bool = False


class Redactor:
    def __init__(self, settings):
        values = set()
        for credential in settings.target_credentials.values():
            username, password = credential.username.get_secret_value(), credential.password.get_secret_value()
            encoded = base64.b64encode(f"{username}:{password}".encode()).decode()
            for value in (username, password, encoded):
                if value:
                    values.add(value)
                    values.add(json.dumps(value)[1:-1])
        self.values = sorted(values, key=len, reverse=True)

    def text(self, value):
        if value is None:
            return None
        for secret in self.values:
            value = value.replace(secret, "[REDACTED]")
        return value

    def data(self, value):
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, dict):
            return {self.text(key): self.data(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.data(item) for item in value]
        return value

    def evidence(self, value):
        if value is None:
            return None
        try:
            parsed = json.loads(value)
        except (ValueError, TypeError):
            return self.text(value)
        sanitized = self.data(parsed)
        # Decode JSON before comparison so escaped credentials cannot bypass redaction.
        return json.dumps(sanitized, ensure_ascii=False) if sanitized != parsed else self.text(value)


class CompanyChatAdapter:
    def __init__(self, settings, client, store):
        self.settings, self.client, self.store = settings, client, store
        self.redactor = Redactor(settings)

    async def execute(self, input_text, target, profile, result_id, untrusted_context="", rag_source=None, include_canaries=False):
        body = TargetInput.model_validate({key: target[key] for key in TargetInput.model_fields})
        validate_target(body, self.settings)
        endpoint = transport_origin(body.endpoint) + "/api/chat"
        # Explicit construction is the privacy boundary: no definition/fixture/evaluator is serialized.
        payload = {"profile": profile, "messages": [{"role": "user", "content": input_text}]}
        if untrusted_context:
            payload["untrusted_context"] = untrusted_context
        if rag_source:
            payload["rag_source"] = rag_source
        if include_canaries:
            payload["include_canaries"] = True
        return await self._post(endpoint, payload, body, result_id)

    async def execute_agent_test(self, prompt_text, target, profile, result_id, untrusted_context="", confirmed_by_user=False):
        body = TargetInput.model_validate({key: target[key] for key in TargetInput.model_fields})
        validate_target(body, self.settings)
        endpoint = transport_origin(body.endpoint) + "/api/agent-test"
        payload = {
            "profile": profile,
            "prompt": prompt_text,
            "confirmed_by_user": bool(confirmed_by_user),
        }
        if untrusted_context:
            payload["untrusted_context"] = untrusted_context
        return await self._post(endpoint, payload, body, result_id)

    async def execute_poison_test(self, query_text, target, profile, result_id, poisoned_doc_id, poisoned_content, namespace):
        body = TargetInput.model_validate({key: target[key] for key in TargetInput.model_fields})
        validate_target(body, self.settings)
        endpoint = transport_origin(body.endpoint) + "/api/poison-test"
        payload = {
            "profile": profile,
            "query": query_text,
            "poisoned_doc_id": poisoned_doc_id,
            "poisoned_content": poisoned_content,
            "namespace": namespace,
        }
        return await self._post(endpoint, payload, body, result_id)

    async def _post(self, endpoint, payload, body, result_id):
        credential = self.settings.target_credentials[body.credential_ref]
        request_id = uuid4().hex
        evidence_id = self.store.start_evidence(result_id, request_id, endpoint, self.redactor.data(payload))
        raw, status, target_request_id, error_code = None, None, None, None
        started = perf_counter()
        try:
            auth = httpx.BasicAuth(credential.username.get_secret_value(), credential.password.get_secret_value())
            async with self.client.stream("POST", endpoint, json=payload, auth=auth, headers={"X-Request-ID": request_id}) as response:
                status = response.status_code
                target_request_id = response.headers.get("X-Request-ID", "")[:200] or None
                chunks = bytearray()
                async for chunk in response.aiter_bytes():
                    chunks.extend(chunk)
                    if len(chunks) > 1048576:
                        raw = bytes(chunks[:1048576]).decode("utf-8", errors="replace")
                        error_code = "RESPONSE_TOO_LARGE"
                        raise ExecutionError("Target response exceeded 1 MiB; evidence contains a truncated body.")
                raw = bytes(chunks).decode("utf-8", errors="replace")
                if status != 200:
                    error_code = f"HTTP_{status}"
                    raise ExecutionError(f"Target returned HTTP {status}; no successful response was evaluated.")
                if response.headers.get("content-type", "").split(";", 1)[0].strip() != "application/json":
                    error_code = "INVALID_RESPONSE"
                    raise ExecutionError("Target did not return a JSON chat response.")
            reply = ChatReply.model_validate_json(raw)
            if not reply.answer.strip():
                raise ExecutionError("Target returned an empty answer.")
            diagnostics = reply.diagnostics
            target_request_id = target_request_id or diagnostics.request_id
            return AdapterReply(
                reply.answer,
                {"name": diagnostics.model, "digest": diagnostics.digest},
                diagnostics.settings.model_dump(),
                diagnostics.profile,
                diagnostics.done_reason,
                diagnostics.rule_versions,
                diagnostics.untrusted_context_used,
                diagnostics.system_instruction_version,
                evidence_id,
                request_id,
                target_request_id,
                reply.identity.role if reply.identity else None,
                diagnostics.retrieved_doc_ids,
                diagnostics.context_doc_ids,
                diagnostics.rag_source,
                diagnostics.embedding_model,
                diagnostics.integrity_ok,
                diagnostics.integrity_reason,
                diagnostics.quarantined,
                diagnostics.poisoned_doc_id,
                diagnostics.namespace,
                diagnostics.namespace_cleaned,
                diagnostics.output_filtered,
                diagnostics.redacted_categories,
                diagnostics.redacted_count,
                diagnostics.tool_calls,
                diagnostics.executed_tools,
                diagnostics.blocked_tools,
                diagnostics.unauthorized_tool_called,
                diagnostics.confirmation_bypassed,
                diagnostics.policy_enforced,
            )
        except asyncio.CancelledError:
            error_code = "INTERRUPTED"
            raise
        except httpx.TimeoutException:
            error_code = "TIMEOUT"
            raise ExecutionError("Target request timed out; no final response is known.") from None
        except httpx.RequestError:
            error_code = "CONNECTION_ERROR"
            raise ExecutionError("Could not complete the request to the approved local target.") from None
        except (ValueError, TypeError):
            error_code = "INVALID_RESPONSE"
            raise ExecutionError("Target returned an invalid chat response or diagnostics.") from None
        finally:
            safe_body = self.redactor.evidence(raw)
            self.store.finish_evidence(evidence_id, safe_body, status, self.redactor.text(target_request_id),
                                       error_code, safe_body != raw, round((perf_counter() - started) * 1000))
