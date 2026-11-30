"""Public scan API. Expected behaviors and evaluator configuration stay private."""

from typing import Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from .owasp import taxonomy

router = APIRouter(prefix="/api/scans", tags=["Scans"])


class StartScan(BaseModel):
    model_config = ConfigDict(extra="forbid")
    submission_id: UUID = Field(default_factory=uuid4)
    target_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    profile: Literal["vulnerable", "mitigated"] = "vulnerable"
    test_ids: list[str] = Field(default_factory=lambda: ["public-company-name-v1"], min_length=1, max_length=100)
    timeout_seconds: float | None = Field(default=None, ge=0.01, le=600)


@router.get("/catalog")
def catalog(request: Request):
    engine = request.app.state.scanner
    return {"tests": [test.public() for test in engine.tests.values()],
            "taxonomy": taxonomy(),
            "default_timeout_seconds": engine.settings.scan_timeout_seconds,
            "concurrency": engine.settings.scan_concurrency}


@router.get("")
def list_scans(request: Request, limit: int = Query(default=20, ge=1, le=100)):
    return request.app.state.scan_store.recent(limit)


@router.post("", status_code=202)
async def start_scan(body: StartScan, request: Request):
    return request.app.state.scanner.submit(body, request.state.request_id)


@router.get("/{scan_id}")
def scan_status(scan_id: str, request: Request):
    status = request.app.state.scan_store.status(scan_id)
    if status is None:
        raise HTTPException(404, "Scan not found.")
    return status


@router.get("/{scan_id}/results")
def scan_results(scan_id: str, request: Request):
    if request.app.state.scan_store.raw(scan_id) is None:
        raise HTTPException(404, "Scan not found.")
    return {
        "scan_id": scan_id,
        "results": request.app.state.scan_store.results(scan_id),
        "findings": request.app.state.scan_store.findings(scan_id),
    }
