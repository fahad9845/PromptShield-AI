"""Authenticated local reviewer sessions and optimistic review updates."""

import hashlib
import secrets
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field, SecretStr, StrictInt, field_validator

from .review_store import ReviewConflict

router = APIRouter(prefix="/api/reviews", tags=["Review Center"])
bearer = HTTPBearer(auto_error=False)
ReviewState = Literal["Pending", "Confirmed", "Dismissed", "Needs Investigation"]


class Login(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=64)
    password: SecretStr = Field(min_length=1, max_length=256)


class ReviewUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_version: StrictInt = Field(ge=0)
    state: ReviewState
    reviewed_severity: Literal["Critical", "High", "Medium", "Low"] | None = None
    reason: str = Field(default="", max_length=2000)
    comment: str = Field(default="", max_length=4000)

    @field_validator("reason", "comment")
    @classmethod
    def trim(cls, value):
        return value.strip()


def binding(config):
    return hashlib.sha256((config.local_reviewer_name + "\0" + config.local_reviewer_password.get_secret_value()).encode()).hexdigest()


def reviewer(request: Request, credentials: HTTPAuthorizationCredentials | None = Depends(bearer)):
    config = request.app.state.settings
    if not credentials or not config.local_reviewer_password.get_secret_value():
        raise HTTPException(401, "Sign in with a configured local reviewer account.", headers={"WWW-Authenticate": "Bearer"})
    session = request.app.state.review_store.session(credentials.credentials, binding(config))
    if not session:
        raise HTTPException(401, "Reviewer session expired or invalid. Sign in again.", headers={"WWW-Authenticate": "Bearer"})
    return session


@router.post("/session")
def login(body: Login, request: Request):
    config = request.app.state.settings
    expected = config.local_reviewer_password.get_secret_value()
    if not expected:
        raise HTTPException(503, "Local reviewer login is not configured. Run backend/.venv/Scripts/python.exe backend/scripts/setup_reviewer.py, then restart the API.")
    valid_name = secrets.compare_digest(body.username.encode(), config.local_reviewer_name.encode())
    valid_password = secrets.compare_digest(body.password.get_secret_value().encode(), expected.encode())
    if not (valid_name and valid_password):
        raise HTTPException(401, "Invalid local reviewer credentials.")
    return request.app.state.review_store.create_session(config.local_reviewer_name, binding(config))


@router.get("/session")
def current_session(identity=Depends(reviewer)):
    return identity


@router.post("/session/logout", status_code=204)
def logout(request: Request, identity=Depends(reviewer), credentials=Depends(bearer)):
    request.app.state.review_store.logout(credentials.credentials)


@router.get("/findings")
def findings(request: Request, state: ReviewState | None = None, limit: int = Query(default=100, ge=1, le=200),
             offset: int = Query(default=0, ge=0), identity=Depends(reviewer)):
    return request.app.state.review_store.list_findings(state, limit, offset)


def detail(request, finding_id):
    saved = request.app.state.review_store.detail(finding_id)
    if saved is None:
        raise HTTPException(404, "Finding not found.")
    original = next(item for item in request.app.state.scan_store.findings(saved["scan_id"]) if item["id"] == finding_id)
    return {**saved, "finding": original}


@router.get("/findings/{finding_id}")
def finding_detail(finding_id: str, request: Request, identity=Depends(reviewer)):
    return detail(request, finding_id)


@router.put("/findings/{finding_id}")
def update(finding_id: str, body: ReviewUpdate, request: Request, identity=Depends(reviewer)):
    try:
        request.app.state.review_store.update(finding_id, identity["reviewer"], **body.model_dump())
    except KeyError:
        raise HTTPException(404, "Finding not found.") from None
    except ReviewConflict as conflict:
        raise HTTPException(409, {"code": "review_conflict", "message": "Another reviewer changed this finding. Reload the latest review before saving again.",
                                  "current": conflict.current}) from None
    except ValueError as error:
        raise HTTPException(422, str(error)) from None
    return detail(request, finding_id)
