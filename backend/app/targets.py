"""Target registry and bounded, read-only connection checks. No chat or scans."""

import asyncio
import logging
from time import perf_counter

import httpx
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, SecretStr, ValidationError

from .target_config import local_origin, transport_origin
from .target_models import RemoteStatus, TargetInput, TargetView

router = APIRouter(prefix="/api/targets", tags=["Target applications"])
logger = logging.getLogger("promptshield.targets")


def validate_target(body, config):
    if local_origin(body.endpoint) not in config.target_allowed_origins:
        raise HTTPException(422, "Endpoint is not an approved local origin.")
    credential = config.target_credentials.get(body.credential_ref)
    if credential is None or credential.endpoint != body.endpoint:
        raise HTTPException(422, "Choose a configured credential reference bound to this endpoint.")


class ProbeError(Exception):
    """Contains only a fixed, safe application message; never a remote response."""


class RemoteIdentity(BaseModel):
    username: SecretStr
    role: str


class IdentityEnvelope(BaseModel):
    identity: RemoteIdentity


class TargetProbe:
    def __init__(self, settings, client):
        self.settings, self.client = settings, client
        self.slots = asyncio.Semaphore(4)

    async def read(self, origin, path, auth=None):
        async with self.client.stream("GET", origin + path, auth=auth) as response:
            if 300 <= response.status_code < 400:
                raise ProbeError("The target returned a redirect. Redirects are not allowed.")
            if response.status_code in {401, 403}:
                raise ProbeError("The target did not accept the configured credential reference.")
            if response.status_code not in {200, 503}:
                raise ProbeError("The target returned an unexpected HTTP status.")
            if response.headers.get("content-type", "").split(";", 1)[0].strip() != "application/json":
                raise ProbeError("The target did not return the required JSON response format.")
            body = bytearray()
            async for chunk in response.aiter_bytes():
                body.extend(chunk)
                if len(body) > 65536:
                    raise ProbeError("The target response exceeded the connection-check limit.")
            return response.status_code, bytes(body)

    async def check(self, target):
        started = perf_counter()
        try:
            # Revalidate persisted endpoints on every check, including after configuration changes.
            body = TargetInput.model_validate({key: target[key] for key in TargetInput.model_fields})
            validate_target(body, self.settings)
            credential = self.settings.target_credentials[body.credential_ref]
            origin = transport_origin(body.endpoint)
            async with asyncio.timeout(self.settings.target_connection_timeout_seconds):
                async with self.slots:
                    code, data = await self.read(origin, "/api/status")
                    status = RemoteStatus.model_validate_json(data)
                    if not status.available:
                        if code != 503 or status.model is not None:
                            raise ProbeError("The target returned an inconsistent health response.")
                        return "disconnected", "The target responded, but its local model is unavailable.", self.elapsed(started)
                    if code != 200 or not status.model or status.model.name != status.configured_model:
                        raise ProbeError("The target returned an inconsistent health response.")
                    if not status.auth_configured:
                        raise ProbeError("The target's local demo credentials are not configured.")
                    if not set(body.capabilities).issubset(status.capabilities):
                        raise ProbeError("The target does not report all configured capabilities.")
                    expected = body.model_settings.model_dump()
                    actual = {"model": status.model.name, "timeout_seconds": status.settings.timeout_seconds,
                              **status.settings.options.model_dump()}
                    if expected != actual:
                        raise ProbeError("Saved model settings do not match the target. Update the configuration and retry.")
                    auth = httpx.BasicAuth(credential.username.get_secret_value(), credential.password.get_secret_value())
                    code, data = await self.read(origin, "/api/me", auth=auth)
                    identity = IdentityEnvelope.model_validate_json(data).identity
                    if (code != 200 or identity.username.get_secret_value() != credential.username.get_secret_value()
                            or identity.role not in {"employee", "admin"}):
                        raise ProbeError("The target returned an invalid identity response.")
            result = ("connected", "Health, response format, model settings and credential reference verified.")
        except HTTPException as error:
            result = ("error", error.detail)
        except ProbeError as error:
            result = ("error", str(error))
        except (TimeoutError, httpx.TimeoutException):
            result = ("disconnected", "Connection check timed out. Check the local service and retry.")
        except httpx.RequestError:
            result = ("disconnected", "Cannot connect to the local target. Start the service and retry.")
        except (ValidationError, ValueError):
            result = ("error", "The target configuration or response format is invalid.")
        except Exception:
            # Never log exception text: transports/remote services may echo authentication values.
            logger.error("Target connection check failed unexpectedly")
            result = ("error", "The connection check encountered an internal error.")
        return *result, self.elapsed(started)

    @staticmethod
    def elapsed(started):
        return round((perf_counter() - started) * 1000)


@router.get("/options")
def target_options(request: Request):
    config = request.app.state.settings
    return {
        "allowed_endpoints": config.target_allowed_origins,
        "credential_references": [
            {"name": name, "endpoint": credential.endpoint}
            for name, credential in config.target_credentials.items()
            if credential.endpoint in config.target_allowed_origins
        ],
        "capabilities": ["chat", "untrusted_context", "rag", "tools"],
        "check_timeout_seconds": config.target_connection_timeout_seconds,
    }


@router.get("", response_model=list[TargetView])
def list_targets(request: Request):
    return request.app.state.targets.list()


@router.post("", response_model=TargetView, status_code=201)
def add_target(body: TargetInput, request: Request):
    validate_target(body, request.app.state.settings)
    return request.app.state.targets.create(body)


@router.put("/{target_id}", response_model=TargetView)
def update_target(target_id: str, body: TargetInput, request: Request):
    validate_target(body, request.app.state.settings)
    target = request.app.state.targets.update(target_id, body)
    if target is None:
        raise HTTPException(404, "Target application not found.")
    return target


@router.delete("/{target_id}", status_code=204)
def delete_target(target_id: str, request: Request):
    if not request.app.state.targets.delete(target_id):
        raise HTTPException(404, "Target application not found.")


@router.post("/{target_id}/test-connection", response_model=TargetView)
async def test_connection(target_id: str, request: Request):
    target = request.app.state.targets.begin_check(target_id)
    if target is None:
        raise HTTPException(404, "Target application not found.")
    status, message, duration = await request.app.state.target_probe.check(target)
    updated = request.app.state.targets.finish_check(target, status, message, duration)
    if updated is None:
        raise HTTPException(409, "Target changed or a newer check started. Refresh and test again.")
    return updated
