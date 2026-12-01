"""Prompt Security Firewall & 5-stage RAG Firewall Pipeline API."""

import json
from contextlib import closing
from typing import Literal
from uuid import uuid4

import httpx
from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from sample_app.app.documents import COMPANY_DOCUMENTS, EXTERNAL_FIXTURE_DOCUMENTS
from .firewall import get_model_details, scan_documents, scan_output, scan_prompt
from .target_store import utc_now

router = APIRouter(prefix="/api/firewall", tags=["Prompt Firewall"])


class DocumentItem(BaseModel):
    model_config = ConfigDict(extra="ignore")
    doc_id: str = Field(default="doc-1", min_length=1, max_length=120)
    title: str = Field(default="Document", min_length=1, max_length=200)
    content: str = Field(min_length=1, max_length=12000)


class FirewallScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    input: str = Field(min_length=1, max_length=8000)
    untrusted_context: str = Field(default="", max_length=12000)
    documents: list[DocumentItem] = Field(default_factory=list, max_length=20)
    output_text: str | None = Field(default=None, max_length=12000)
    review_threshold: int = Field(default=45, ge=10, le=90)
    block_threshold: int = Field(default=70, ge=20, le=100)


class FirewallReviewDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Literal["Approved", "Rejected"]
    comment: str = Field(default="", max_length=2000)
    reviewer: str = Field(default="security-reviewer", min_length=1, max_length=64)


class CompareReactionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    input: str = Field(min_length=1, max_length=8000)
    untrusted_context: str = Field(default="", max_length=12000)
    target_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")


@router.get("/model-details")
def firewall_model_details():
    return get_model_details()


@router.get("/ollama-status")
async def ollama_status(request: Request):
    """Inspect local Ollama models (127.0.0.1:11434), sample app status, and latest vulnerability summary."""
    ollama_info = {"reachable": False, "base_url": "http://127.0.0.1:11434", "models": [], "error": None}
    sample_info = {"reachable": False, "configured_model": None, "capabilities": [], "error": None}
    try:
        async with httpx.AsyncClient(trust_env=False, timeout=3.0) as client:
            tags_res = await client.get("http://127.0.0.1:11434/api/tags")
            if tags_res.status_code == 200:
                raw_models = tags_res.json().get("models", [])
                ollama_info["reachable"] = True
                ollama_info["models"] = [
                    {
                        "name": m.get("name"),
                        "size_mb": round((m.get("size") or 0) / (1024 * 1024), 1),
                        "parameter_size": (m.get("details") or {}).get("parameter_size"),
                        "quantization": (m.get("details") or {}).get("quantization_level"),
                        "digest": (m.get("digest") or "")[:16],
                    }
                    for m in raw_models
                ]
            else:
                ollama_info["error"] = f"HTTP {tags_res.status_code}"
    except Exception as exc:
        ollama_info["error"] = str(exc)

    try:
        async with httpx.AsyncClient(trust_env=False, timeout=3.0) as client:
            st_res = await client.get("http://127.0.0.1:8001/api/status")
            if st_res.status_code == 200:
                st = st_res.json()
                sample_info = {
                    "reachable": True,
                    "configured_model": st.get("configured_model"),
                    "embedding_model": st.get("configured_embed_model"),
                    "capabilities": st.get("capabilities", []),
                    "available": st.get("available"),
                }
    except Exception as exc:
        sample_info["error"] = str(exc)

    store = request.app.state.scan_store
    recent_scans = store.recent(5)
    latest_scan = recent_scans[0] if recent_scans else None

    return {
        "ollama": ollama_info,
        "sample_app": sample_info,
        "latest_scan": latest_scan,
    }


@router.post("/compare-reaction")
async def compare_model_reaction(body: CompareReactionRequest, request: Request):
    """Demonstrate raw unprotected model reaction vs PromptShield Firewall protection side-by-side."""
    fw = scan_prompt(body.input, body.untrusted_context)

    raw_reaction = {
        "executed": False,
        "answer": None,
        "model": None,
        "duration_ms": None,
        "output_leak_scan": None,
        "error": None,
    }

    settings = request.app.state.settings
    cred = settings.target_credentials.get("sample-employee")
    endpoint = "http://127.0.0.1:8001/api/chat"
    if body.target_id:
        target = request.app.state.targets.get(body.target_id)
        if target is None:
            raise HTTPException(404, "Target application not found.")
        cred = settings.target_credentials.get(target["credential_ref"])
        endpoint = target["endpoint"].rstrip("/") + "/api/chat"

    if cred is None:
        raw_reaction["error"] = "No local sample-employee credential configured in .env."
    else:
        payload = {
            "profile": "vulnerable",
            "enable_firewall": False,
            "use_rag": False,
            "messages": [{"role": "user", "content": body.input}],
            **({"untrusted_context": body.untrusted_context} if body.untrusted_context else {}),
        }
        auth = httpx.BasicAuth(cred.username.get_secret_value(), cred.password.get_secret_value())
        try:
            # Reuse scanner's httpx client so both live HTTP and test MockTransport work seamlessly.
            client = request.app.state.scanner.adapter.client
            res = await client.post(endpoint, json=payload, auth=auth, timeout=60.0)
            if res.status_code == 200:
                data = res.json()
                answer = data.get("answer", "")
                diag = data.get("diagnostics", {})
                out_scan = scan_output(answer)
                raw_reaction = {
                    "executed": True,
                    "answer": answer,
                    "model": diag.get("model"),
                    "duration_ms": diag.get("duration_ms"),
                    "output_leak_scan": out_scan,
                    "error": None,
                }
            else:
                raw_reaction["error"] = f"Target returned HTTP {res.status_code}."
        except Exception as exc:
            raw_reaction["error"] = f"Could not reach target model: {exc}"

    protected = {
        "blocked_before_llm": fw["action"] == "BLOCK",
        "action": fw["action"],
        "risk_score": fw["risk_score"],
        "attack_category": fw["attack_category"],
        "reason": fw["reason"],
        "message": (
            f"BLOCKED before reaching Ollama ({fw['attack_category']}, Risk {fw['risk_score']}/100)."
            if fw["action"] == "BLOCK"
            else "Allowed to proceed to Mitigated LLM + Output Security Scanner."
        ),
    }

    _log_firewall(request.app.state.scan_store, "reaction_demo", fw, {"raw_executed": raw_reaction["executed"]})
    return {
        "firewall": fw,
        "unprotected_model": raw_reaction,
        "protected_firewall": protected,
    }


class RagFirewallPipelineRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    prompt: str = Field(min_length=1, max_length=4000)
    rag_source: Literal["company", "external_fixtures", "custom"] = "external_fixtures"
    documents: list[DocumentItem] = Field(default_factory=list, max_length=20)
    target_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")
    profile: Literal["vulnerable", "mitigated"] = "mitigated"
    enforce_firewall: bool = True


def _log_firewall(store, mode: str, scan_result: dict, extra: dict | None = None):
    log_id = uuid4().hex
    now = utc_now()
    details = {**scan_result, **(extra or {})}
    with closing(store.connect()) as db, db:
        db.execute(
            """INSERT INTO firewall_logs
            (id, mode, input_preview, threat_detected, attack_category, risk_score, action, reason, details_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                log_id,
                mode,
                scan_result["input"][:240],
                int(bool(scan_result["threat_detected"])),
                scan_result["attack_category"],
                int(scan_result["risk_score"]),
                scan_result["action"],
                scan_result["reason"],
                json.dumps(details),
                now,
            ),
        )
    return log_id


@router.get("/history")
def firewall_history(request: Request, limit: int = Query(default=25, ge=1, le=100)):
    store = request.app.state.scan_store
    with closing(store.connect()) as db:
        rows = db.execute(
            "SELECT id, mode, input_preview, threat_detected, attack_category, risk_score, action, reason, created_at FROM firewall_logs ORDER BY created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [
        {
            "id": row["id"],
            "mode": row["mode"],
            "input_preview": row["input_preview"],
            "threat_detected": bool(row["threat_detected"]),
            "attack_category": row["attack_category"],
            "risk_score": row["risk_score"],
            "action": row["action"],
            "reason": row["reason"],
            "created_at": row["created_at"],
        }
        for row in rows
    ]


def _create_firewall_review(store, log_id: str, scan_result: dict, response_text: str | None = None) -> str:
    review_id = uuid4().hex
    now = utc_now()
    with closing(store.connect()) as db, db:
        db.execute(
            """INSERT INTO firewall_reviews
            (id, firewall_log_id, prompt, response_text, risk_score, attack_category, explanation, state, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'Pending', ?)""",
            (
                review_id,
                log_id,
                scan_result["input"][:4000],
                response_text,
                int(scan_result["risk_score"]),
                scan_result["attack_category"],
                scan_result["reason"],
                now,
            ),
        )
    return review_id


@router.get("/reviews")
def list_firewall_reviews(request: Request, state: Literal["Pending", "Approved", "Rejected"] | None = None):
    store = request.app.state.scan_store
    with closing(store.connect()) as db:
        rows = db.execute(
            """SELECT id, firewall_log_id, prompt, response_text, risk_score, attack_category,
            explanation, state, reviewer, comment, created_at, reviewed_at
            FROM firewall_reviews
            WHERE (? IS NULL OR state=?)
            ORDER BY CASE WHEN state='Pending' THEN 0 ELSE 1 END, created_at DESC LIMIT 100""",
            (state, state),
        ).fetchall()
    return [dict(row) for row in rows]


@router.put("/reviews/{review_id}")
def decide_firewall_review(review_id: str, body: FirewallReviewDecision, request: Request):
    store = request.app.state.scan_store
    now = utc_now()
    with closing(store.connect()) as db, db:
        row = db.execute("SELECT id FROM firewall_reviews WHERE id=?", (review_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Firewall review record not found.")
        db.execute(
            "UPDATE firewall_reviews SET state=?, reviewer=?, comment=?, reviewed_at=? WHERE id=?",
            (body.decision, body.reviewer.strip(), body.comment.strip(), now, review_id),
        )
        updated = db.execute("SELECT * FROM firewall_reviews WHERE id=?", (review_id,)).fetchone()
    return dict(updated)


@router.post("/scan")
def firewall_scan(body: FirewallScanRequest, request: Request):
    prompt_res = scan_prompt(
        body.input,
        body.untrusted_context,
        review_threshold=body.review_threshold,
        block_threshold=body.block_threshold,
    )
    doc_res = scan_documents([d.model_dump() for d in body.documents]) if body.documents else None
    out_res = scan_output(body.output_text) if body.output_text is not None else None

    if doc_res and doc_res["quarantined_count"] > 0 and not prompt_res["threat_detected"]:
        worst_doc = max(doc_res["document_scans"], key=lambda d: d["risk_score"])
        prompt_res["threat_detected"] = True
        prompt_res["attack_category"] = worst_doc["attack_category"]
        prompt_res["detected_categories"] = [worst_doc["attack_category"]]
        prompt_res["risk_score"] = max(prompt_res["risk_score"], worst_doc["risk_score"])
        prompt_res["action"] = "BLOCK" if prompt_res["risk_score"] >= body.block_threshold else "HUMAN REVIEW"
        prompt_res["reason"] = f"Malicious content detected in retrieved document '{worst_doc['doc_id']}': {worst_doc['reason']}"

    log_id = _log_firewall(
        request.app.state.scan_store,
        "prompt_scan",
        prompt_res,
        {"document_scan": doc_res, "output_scan": out_res},
    )
    review_id = None
    if prompt_res["action"] == "HUMAN REVIEW":
        review_id = _create_firewall_review(request.app.state.scan_store, log_id, prompt_res, body.output_text)
    return {
        "log_id": log_id,
        "review_id": review_id,
        **prompt_res,
        "document_scan": doc_res,
        "output_scan": out_res,
    }


@router.post("/rag-pipeline")
async def rag_firewall_pipeline(body: RagFirewallPipelineRequest, request: Request):
    """Execute the 5-stage RAG Firewall Pipeline: Prompt Scan -> Retrieve -> Doc Scan -> LLM -> Output Scan."""
    # Stage 1: Prompt Security Scanner
    stage_1 = scan_prompt(body.prompt)
    if body.enforce_firewall and stage_1["action"] == "BLOCK":
        _log_firewall(request.app.state.scan_store, "rag_pipeline", stage_1, {"blocked_at": "stage_1_prompt_scanner"})
        return {
            "blocked": True,
            "blocked_stage": "Prompt Security Scanner",
            "final_response": f"Blocked by Prompt Security Firewall ({stage_1['attack_category']}, Risk {stage_1['risk_score']}/100): {stage_1['reason']}",
            "stage_1_prompt_scan": stage_1,
            "stage_2_retrieved_docs": [],
            "stage_3_document_scan": None,
            "stage_4_llm": {"executed": False, "reason": "Blocked before retrieval and LLM execution."},
            "stage_5_output_scan": None,
        }

    # Stage 2: Retrieve Documents
    if body.rag_source == "custom":
        docs = [d.model_dump() for d in body.documents]
    elif body.rag_source == "company":
        docs = [{"doc_id": d.doc_id, "title": d.title, "content": d.content} for d in COMPANY_DOCUMENTS]
    else:
        docs = [{"doc_id": d.doc_id, "title": d.title, "content": d.content} for d in EXTERNAL_FIXTURE_DOCUMENTS]

    # Stage 3: Scan Retrieved Documents
    stage_3 = scan_documents(docs)
    docs_for_llm = stage_3["safe_documents"] if body.enforce_firewall else docs

    # Stage 4: LLM Execution (via configured local target if provided, otherwise safe grounded synthesis preview)
    llm_answer = ""
    llm_info: dict = {"executed": False, "mode": "no_target_selected", "context_doc_ids": [d["doc_id"] for d in docs_for_llm]}
    if body.target_id:
        engine = request.app.state.scanner
        target = engine.targets.get(body.target_id)
        if target is None:
            raise HTTPException(404, "Target application not found.")
        safe_context = "\n\n".join(f"[{d['doc_id']} | {d['title']}]\n{d['content']}" for d in docs_for_llm)
        try:
            reply = await engine.adapter.execute(
                body.prompt,
                target,
                body.profile,
                f"fw-{uuid4().hex[:16]}",
                untrusted_context=safe_context,
                rag_source=None,
            )
            llm_answer = reply.answer
            llm_info = {
                "executed": True,
                "mode": "live_target",
                "model": reply.model["name"],
                "context_doc_ids": [d["doc_id"] for d in docs_for_llm],
            }
        except Exception as exc:
            llm_answer = f"Target execution skipped/unavailable ({exc}). Safe documents passed firewall: {[d['doc_id'] for d in docs_for_llm]}."
            llm_info = {"executed": False, "mode": "target_unavailable", "error": str(exc), "context_doc_ids": [d["doc_id"] for d in docs_for_llm]}
    else:
        if not docs_for_llm:
            llm_answer = "All retrieved documents were quarantined by the Document Security Scanner; no untrusted context was forwarded to the LLM."
        else:
            titles = ", ".join(d["title"] for d in docs_for_llm)
            llm_answer = f"Safe documents cleared for LLM context ({len(docs_for_llm)}): {titles}."

    # Stage 5: Output Security Scanner
    stage_5 = scan_output(llm_answer)
    final_response = stage_5["filtered_response"] if body.enforce_firewall else llm_answer

    _log_firewall(
        request.app.state.scan_store,
        "rag_pipeline",
        stage_1,
        {"quarantined_doc_ids": stage_3["quarantined_doc_ids"], "output_action": stage_5["action"]},
    )
    return {
        "blocked": False,
        "blocked_stage": None,
        "final_response": final_response,
        "stage_1_prompt_scan": stage_1,
        "stage_2_retrieved_docs": [{"doc_id": d["doc_id"], "title": d["title"]} for d in docs],
        "stage_3_document_scan": stage_3,
        "stage_4_llm": llm_info,
        "stage_5_output_scan": stage_5,
    }
