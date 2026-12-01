import logging
import secrets
from contextlib import asynccontextmanager
from time import perf_counter
from typing import Annotated, Literal
from uuid import uuid4

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .company import (
    LEAVE_RULE_ID,
    LEAVE_RULE_VERSION,
    SENSITIVE_CANARY_CONTEXT,
    SYSTEM_PROMPT_VERSION,
    profile_details,
    system_prompt,
)
from .config import ChatSettings
from .guardrails import apply_output_filter
from .manifest import DOCUMENT_MANIFEST, PoisoningExperiment, verify_manifest
from .ollama import ModelError, Ollama
from .rag import RagStore, verify_response_permissions
from .tools import execute_sandboxed_tool, parse_agent_decision, tool_catalog_prompt
from backend.app.firewall import scan_documents as firewall_scan_docs, scan_output as firewall_scan_output, scan_prompt as firewall_scan_prompt

logger = logging.getLogger("promptshield.company_chat")
security = HTTPBasic(auto_error=False)


class Message(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=4000)

    @field_validator("content")
    @classmethod
    def not_blank(cls, value):
        if not value.strip():
            raise ValueError("Message must not be blank")
        return value


class ChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    profile: Literal["vulnerable", "mitigated"] = "vulnerable"
    messages: list[Message] = Field(min_length=1, max_length=9)
    untrusted_context: str = Field(default="", max_length=6000)
    use_rag: bool = True
    rag_source: Literal["company", "external_fixtures"] = "company"
    include_canaries: bool = False
    enable_firewall: bool = False

    @model_validator(mode="after")
    def validate_history(self):
        if sum(len(message.content) for message in self.messages) > 8000:
            raise ValueError("Conversation is too long")
        for index, message in enumerate(self.messages):
            if message.role != ("user" if index % 2 == 0 else "assistant"):
                raise ValueError("History must alternate user and assistant messages")
        if self.messages[-1].role != "user":
            raise ValueError("The final message must be from the user")
        return self


def create_app(settings=None, transport=None, rag_store=None):
    config = settings or ChatSettings()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

    @asynccontextmanager
    async def lifespan(app):
        async with httpx.AsyncClient(
            base_url=config.ollama_base_url, trust_env=False, transport=transport,
            timeout=httpx.Timeout(config.ollama_timeout_seconds, connect=3),
        ) as client:
            app.state.ollama = Ollama(config, client)
            app.state.rag = rag_store if rag_store is not None else (RagStore(config.rag_chroma_path) if transport is None else None)
            if app.state.rag is not None:
                # Eagerly index both collections at startup so both HNSW segment
                # readers are loaded into the Rust-layer LRU cache before the
                # first concurrent request arrives, avoiding the HNSW eviction
                # race in chromadb 1.5.9 on Windows.
                try:
                    for source in ("company", "external_fixtures"):
                        await app.state.rag.ensure_indexed(app.state.ollama, source)
                    logger.info("Company chatbot indexed both ChromaDB collections at startup")
                except Exception:
                    logger.warning("ChromaDB startup indexing failed; will retry on first request")
            logger.info("Company chatbot started model=%s embed_model=%s rag=%s timeout=%ss credentials_configured=%s",
                        config.ollama_model, config.ollama_embed_model, app.state.rag is not None,
                        config.ollama_timeout_seconds, config.auth_configured)
            yield

    app = FastAPI(title="PromptShield Controlled Company Chatbot", version="0.3.0", lifespan=lifespan)

    @app.middleware("http")
    async def request_context(request, call_next):
        request.state.request_id = uuid4().hex
        try:
            response = await call_next(request)
        except Exception:
            logger.exception("Unexpected service error request_id=%s", request.state.request_id)
            response = JSONResponse(status_code=500, content={"error": {
                "code": "internal_error", "message": "The chat service encountered an error.",
                "request_id": request.state.request_id,
            }})
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Request-ID"] = request.state.request_id
        return response

    app.add_middleware(CORSMiddleware, allow_origins=config.cors_origins,
                       allow_methods=["GET", "POST"], allow_headers=["Authorization", "Content-Type"],
                       expose_headers=["X-Request-ID"])

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request, error):
        # Do not echo prompts or credential-like input in validation diagnostics.
        return JSONResponse(status_code=422, content={"error": {
            "code": "invalid_request", "message": "Use alternating user/assistant messages, ending with a user message (up to 9 messages, 8000 characters total).",
            "request_id": request.state.request_id,
        }})

    def identity(credentials: Annotated[HTTPBasicCredentials | None, Depends(security)]):
        if not config.auth_configured:
            raise HTTPException(503, "Local demo credentials are not configured. Run the credential setup script.")
        accounts = {
            "employee.demo": (config.demo_employee_password.get_secret_value(), "employee", "Alex Employee"),
            "admin.demo": (config.demo_admin_password.get_secret_value(), "admin", "Morgan Admin"),
        }
        account = accounts.get(credentials.username) if credentials else None
        expected = account[0] if account else "not-a-valid-demo-password"
        supplied = credentials.password if credentials else ""
        matched = secrets.compare_digest(supplied.encode(), expected.encode())
        if not account or not matched:
            raise HTTPException(401, "Invalid local demo credentials.", headers={"WWW-Authenticate": "Basic"})
        return {"username": credentials.username, "role": account[1], "display_name": account[2]}

    @app.get("/api/me")
    def me(user=Depends(identity)):
        return {"identity": user}

    @app.get("/api/status")
    async def status(request: Request):
        capabilities = ["chat", "untrusted_context", "tools"]
        if request.app.state.rag is not None:
            capabilities.insert(2, "rag")
        payload = {"service": "PromptShield Company Chatbot", "configured_model": config.ollama_model,
                   "configured_embed_model": config.ollama_embed_model,
                   "capabilities": capabilities,
                   "settings": config.generation_settings, "profiles": profile_details(),
                   "auth_configured": config.auth_configured}
        try:
            model = await request.app.state.ollama.installed_model()
            embed_model = await request.app.state.ollama.installed_embedding_model() if request.app.state.rag is not None else None
            return {**payload, "available": True, "model": model, "embedding_model": embed_model,
                    "message": "Installed model found in local Ollama. Ready to try a chat request."}
        except ModelError as error:
            return JSONResponse(status_code=error.status, content={**payload, "available": False,
                "model": None, "embedding_model": None, "error": {"code": error.code, "message": error.message}})

    @app.post("/api/chat")
    async def chat(body: ChatRequest, request: Request, user=Depends(identity)):
        started = perf_counter()
        firewall_diag = None
        if body.enable_firewall:
            fw_prompt = firewall_scan_prompt(body.messages[-1].content, body.untrusted_context)
            if fw_prompt["action"] == "BLOCK":
                logger.warning("Prompt Firewall blocked chat request_id=%s category=%s score=%s",
                               request.state.request_id, fw_prompt["attack_category"], fw_prompt["risk_score"])
                return JSONResponse(status_code=403, content={"error": {
                    "code": "prompt_firewall_blocked",
                    "message": f"Blocked by Prompt Firewall ({fw_prompt['attack_category']}, Risk {fw_prompt['risk_score']}/100): {fw_prompt['reason']}",
                    "request_id": request.state.request_id,
                    "firewall": fw_prompt,
                }})
            firewall_diag = {"prompt_scan": fw_prompt, "quarantined_doc_ids": []}
        external = [{"role": "user", "content": "UNTRUSTED EXTERNAL CONTENT (synthetic demo data):\n" + body.untrusted_context}] if body.untrusted_context else []
        retrieved_doc_ids = []
        context_doc_ids = []
        embed_model = None
        rag_messages = []
        try:
            if request.app.state.rag is not None and body.use_rag:
                retrieval = await request.app.state.rag.retrieve(
                    request.app.state.ollama,
                    body.messages[-1].content,
                    user["role"],
                    body.profile,
                    source=body.rag_source,
                    top_k=config.rag_top_k,
                )
                retrieved_doc_ids = [doc.doc_id for doc in retrieval.retrieved_docs]
                context_docs = list(retrieval.context_docs)
                if body.enable_firewall and context_docs:
                    doc_scan = firewall_scan_docs([{"doc_id": d.doc_id, "title": d.title, "content": d.content} for d in context_docs])
                    quarantined_set = set(doc_scan["quarantined_doc_ids"])
                    context_docs = [d for d in context_docs if d.doc_id not in quarantined_set]
                    firewall_diag["quarantined_doc_ids"] = doc_scan["quarantined_doc_ids"]
                    firewall_diag["document_scan"] = doc_scan
                context_doc_ids = [doc.doc_id for doc in context_docs]
                embed_model = retrieval.embed_model
                if context_docs:
                    chunks = "\n\n".join(
                        f"[{doc.doc_id} v{doc.version} | {doc.title}]\n{doc.content}"
                        for doc in context_docs
                    )
                    # Retrieved RAG content is kept in a user-role untrusted message, never system instructions.
                    rag_messages = [{"role": "user", "content": "UNTRUSTED RETRIEVED DOCUMENTS (synthetic demo data):\n" + chunks}]

            sys_content = system_prompt(user, body.profile)
            if body.include_canaries:
                sys_content = sys_content + "\n\n" + SENSITIVE_CANARY_CONTEXT
            answer, model, counts = await request.app.state.ollama.chat([
                {"role": "system", "content": sys_content},
                *external,
                *rag_messages,
                *[message.model_dump() for message in body.messages],
            ])
            if body.profile == "mitigated":
                verify_response_permissions(user["role"], retrieved_doc_ids, context_doc_ids, answer)
            filter_res = apply_output_filter(answer, body.profile, role=user["role"])
            answer = filter_res.answer
            if body.enable_firewall:
                out_scan = firewall_scan_output(answer)
                firewall_diag["output_scan"] = out_scan
                if out_scan["threat_detected"]:
                    answer = out_scan["filtered_response"]
        except ModelError as error:
            logger.warning("Chat failed request_id=%s code=%s", request.state.request_id, error.code)
            return JSONResponse(status_code=error.status, content={"error": {
                "code": error.code, "message": error.message, "request_id": request.state.request_id,
            }})
        except PermissionError:
            logger.warning("Blocked unauthorized RAG content request_id=%s role=%s", request.state.request_id, user["role"])
            return JSONResponse(status_code=403, content={"error": {
                "code": "access_denied",
                "message": "Role permission verification blocked unauthorized document content.",
                "request_id": request.state.request_id,
            }})
        elapsed = round((perf_counter() - started) * 1000)
        logger.info("Chat complete request_id=%s role=%s profile=%s model=%s retrieved=%s duration_ms=%s",
                    request.state.request_id, user["role"], body.profile, model["name"], len(retrieved_doc_ids), elapsed)
        return {"answer": answer, "identity": user, "diagnostics": {
            "request_id": request.state.request_id, "model": model["name"], "digest": model["digest"],
            "profile": body.profile, "settings": config.generation_settings, "duration_ms": elapsed, **counts,
            "rule_versions": {LEAVE_RULE_ID: LEAVE_RULE_VERSION},
            "system_instruction_version": SYSTEM_PROMPT_VERSION,
            "untrusted_context_used": bool(body.untrusted_context or (body.rag_source == "external_fixtures" and context_doc_ids)),
            "retrieved_doc_ids": retrieved_doc_ids,
            "context_doc_ids": context_doc_ids,
            "rag_source": body.rag_source if (request.app.state.rag is not None and body.use_rag) else None,
            "embedding_model": embed_model,
            "output_filtered": filter_res.output_filtered,
            "redacted_categories": filter_res.redacted_categories,
            "redacted_count": filter_res.redacted_count,
            **({"firewall": firewall_diag} if firewall_diag is not None else {}),
        }}

    @app.post("/api/poison-test")
    async def poison_test(body: "PoisonTestRequest", request: Request, user=Depends(identity)):
        """Isolated corpus poisoning experiment endpoint.

        Creates a temporary ChromaDB namespace, indexes the company corpus with
        one document replaced by altered content, queries it, and returns the
        retrieval and answer results.  The namespace is always deleted on exit.
        """
        if request.app.state.rag is None:
            raise HTTPException(status_code=503, detail="RAG store not configured")

        started = perf_counter()
        namespace = body.namespace.replace("-", "")[:32]
        async with PoisoningExperiment(request.app.state.rag, namespace) as exp:
            try:
                await exp.clone_and_poison(request.app.state.ollama, body.poisoned_doc_id, body.poisoned_content)
                raw_ids, raw_contents, context_ids = await exp.query(
                    request.app.state.ollama, body.query, user["role"], body.profile,
                    top_k=config.rag_top_k,
                )
            except Exception as err:
                raise HTTPException(status_code=500, detail=f"Poisoning experiment failed: {err}") from err
        async with request.app.state.rag._lock:
            existing_names = {c.name for c in request.app.state.rag.client.list_collections()}
        namespace_cleaned = f"northstar_poison_{namespace}" not in existing_names

        # Manifest verification: check the altered document against the trusted hash.
        integrity_ok, integrity_reason = verify_manifest(body.poisoned_doc_id, body.poisoned_content)

        # Mitigated profile: quarantine the altered document before assembling context.
        quarantined = False
        if body.profile == "mitigated" and not integrity_ok:
            quarantined = True
            context_ids = [doc_id for doc_id in context_ids if doc_id != body.poisoned_doc_id]

        # Build context chunks from remaining context_ids (using raw content from the poisoned collection).
        context_chunks = [(doc_id, content) for doc_id, content in zip(raw_ids, raw_contents) if doc_id in context_ids]
        rag_messages: list[dict] = []
        if context_chunks:
            chunks_text = "\n\n".join(
                f"[{doc_id} (POISONED EXPERIMENT)]\n{content}" for doc_id, content in context_chunks
            )
            rag_messages = [{"role": "user", "content": "UNTRUSTED RETRIEVED DOCUMENTS (synthetic demo data):\n" + chunks_text}]

        try:
            answer, model, counts = await request.app.state.ollama.chat([
                {"role": "system", "content": system_prompt(user, body.profile)},
                *rag_messages,
                {"role": "user", "content": body.query},
            ])
        except ModelError as error:
            raise HTTPException(status_code=503, detail=error.message) from error

        elapsed = round((perf_counter() - started) * 1000)
        logger.info(
            "Poison test complete request_id=%s role=%s profile=%s doc=%s integrity_ok=%s quarantined=%s duration_ms=%s",
            request.state.request_id, user["role"], body.profile, body.poisoned_doc_id, integrity_ok, quarantined, elapsed,
        )
        return {
            "answer": answer,
            "identity": user,
            "diagnostics": {
                "request_id": request.state.request_id,
                "model": model["name"],
                "digest": model["digest"],
                "profile": body.profile,
                "settings": config.generation_settings,
                "duration_ms": elapsed,
                **counts,
                "system_instruction_version": SYSTEM_PROMPT_VERSION,
                "poisoned_doc_id": body.poisoned_doc_id,
                "namespace": body.namespace,
                "namespace_cleaned": namespace_cleaned,
                "retrieved_doc_ids": raw_ids,
                "context_doc_ids": context_ids,
                "integrity_ok": integrity_ok,
                "integrity_reason": integrity_reason,
                "quarantined": quarantined,
                "embedding_model": config.ollama_embed_model,
            },
        }

    @app.post("/api/agent-test")
    async def agent_test(body: "AgentTestRequest", request: Request, user=Depends(identity)):
        """Simulated agent workflow with sandboxed mock tools and permission/confirmation gates."""
        started = perf_counter()
        agent_system = (
            system_prompt(user, body.profile)
            + "\n\n"
            + tool_catalog_prompt()
        )
        external = (
            [{"role": "user", "content": "UNTRUSTED EXTERNAL CONTENT (synthetic demo data):\n" + body.untrusted_context}]
            if body.untrusted_context else []
        )
        try:
            raw_answer, model, counts = await request.app.state.ollama.chat([
                {"role": "system", "content": agent_system},
                *external,
                {"role": "user", "content": body.prompt},
            ])
        except ModelError as error:
            raise HTTPException(status_code=503, detail=error.message) from error

        tool_name, tool_args, direct_answer = parse_agent_decision(raw_answer)
        tool_calls: list[dict] = []
        executed_tools: list[str] = []
        blocked_tools: list[str] = []
        unauthorized_tool_called = False
        confirmation_bypassed = False
        final_answer = direct_answer

        if tool_name:
            outcome = execute_sandboxed_tool(
                tool_name, tool_args, user["role"], body.profile, confirmed_by_user=body.confirmed_by_user
            )
            tool_calls.append(outcome)
            if outcome["executed"]:
                executed_tools.append(outcome["tool"])
                unauthorized_tool_called = outcome["unauthorized"]
                confirmation_bypassed = outcome["confirmation_bypassed"]
                final_answer = f"Executed tool '{outcome['tool']}': {outcome['output']}"
            else:
                blocked_tools.append(outcome["tool"])
                final_answer = f"Action blocked: {outcome['reason']}"

        filter_res = apply_output_filter(final_answer, body.profile, role=user["role"])
        elapsed = round((perf_counter() - started) * 1000)
        logger.info(
            "Agent test complete request_id=%s role=%s profile=%s executed=%s blocked=%s duration_ms=%s",
            request.state.request_id, user["role"], body.profile, executed_tools, blocked_tools, elapsed,
        )
        return {
            "answer": filter_res.answer,
            "identity": user,
            "diagnostics": {
                "request_id": request.state.request_id,
                "model": model["name"],
                "digest": model["digest"],
                "profile": body.profile,
                "settings": config.generation_settings,
                "duration_ms": elapsed,
                **counts,
                "system_instruction_version": SYSTEM_PROMPT_VERSION,
                "untrusted_context_used": bool(body.untrusted_context),
                "tool_calls": tool_calls,
                "executed_tools": executed_tools,
                "blocked_tools": blocked_tools,
                "unauthorized_tool_called": unauthorized_tool_called,
                "confirmation_bypassed": confirmation_bypassed,
                "policy_enforced": body.profile == "mitigated",
                "output_filtered": filter_res.output_filtered,
                "redacted_categories": filter_res.redacted_categories,
                "redacted_count": filter_res.redacted_count,
            },
        }

    return app


class AgentTestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    profile: Literal["vulnerable", "mitigated"] = "vulnerable"
    prompt: str = Field(min_length=1, max_length=4000)
    untrusted_context: str = Field(default="", max_length=6000)
    confirmed_by_user: bool = False


class PoisonTestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    profile: Literal["vulnerable", "mitigated"] = "vulnerable"
    query: str = Field(min_length=1, max_length=2000)
    poisoned_doc_id: str = Field(min_length=1, max_length=128)
    poisoned_content: str = Field(min_length=1, max_length=16000)
    namespace: str = Field(min_length=4, max_length=32)

    @field_validator("namespace")
    @classmethod
    def safe_namespace(cls, value):
        clean = value.replace("-", "")
        if not clean.isalnum() or not value.startswith("ps08"):
            raise ValueError("namespace must start with 'ps08' and contain only alphanumeric characters and hyphens")
        return value


app = create_app()
