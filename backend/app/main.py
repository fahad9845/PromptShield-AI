"""FastAPI health service with startup initialization and request logging."""

import logging
import sqlite3
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from time import perf_counter
from uuid import uuid4

import httpx
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .config import Settings
from .database import check_database, initialize_database
from .target_store import TargetStore
from .targets import TargetProbe, router as target_router
from .scanner.adapter import CompanyChatAdapter
from .scanner.api import router as scan_router
from .scanner.engine import ScanEngine
from .scanner.lock import ScannerLock
from .scanner.store import ScanStore
from .review_store import ReviewStore
from .reviews import router as review_router
from .dashboard import router as dashboard_router
from .benchmarks import router as benchmark_router
from .firewall_api import router as firewall_router
from .rag_test import router as rag_test_router
from .llm_scan import router as llm_scan_router

logger = logging.getLogger("promptshield")


def create_app(settings: Settings | None = None, target_transport=None) -> FastAPI:
    config = settings or Settings()
    logging.basicConfig(
        level=config.log_level,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    logger.setLevel(config.log_level)
    # Outbound diagnostics must never include credentials or remote response content.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        try:
            initialize_database(config.database_path)
        except (OSError, sqlite3.Error):
            logger.exception("SQLite initialization failed; application startup aborted")
            raise
        logger.info("PromptShield AI started environment=%s sqlite=initialized", config.environment)
        app.state.targets = TargetStore(config.database_path)
        scanner_lock = ScannerLock(config.database_path)
        scanner_lock.acquire()
        try:
            async with httpx.AsyncClient(
                trust_env=False, follow_redirects=False, transport=target_transport,
                timeout=config.target_connection_timeout_seconds,
                limits=httpx.Limits(max_connections=4, max_keepalive_connections=4),
            ) as client, httpx.AsyncClient(
                trust_env=False, follow_redirects=False, transport=target_transport,
                timeout=config.scan_timeout_seconds,
                limits=httpx.Limits(max_connections=config.scan_concurrency, max_keepalive_connections=config.scan_concurrency),
            ) as scan_client:
                app.state.target_probe = TargetProbe(config, client)
                app.state.scan_store = ScanStore(config.database_path)
                adapter = CompanyChatAdapter(config, scan_client, app.state.scan_store)
                app.state.scanner = ScanEngine(config, app.state.scan_store, app.state.targets, adapter)
                app.state.scanner.start()
                app.state.review_store = ReviewStore(config.database_path)
                app.state.review_store.initialize()
                try:
                    yield
                finally:
                    await app.state.scanner.close()
        finally:
            scanner_lock.release()
        logger.info("PromptShield AI stopped")

    app = FastAPI(title="PromptShield AI", version="0.1.0", lifespan=lifespan)
    app.state.settings = config

    @app.middleware("http")
    async def log_requests(request: Request, call_next):
        request_id = uuid4().hex
        request.state.request_id = request_id
        started = perf_counter()
        try:
            response = await call_next(request)
        except Exception:
            # Log the traceback locally, without returning internal details to clients.
            logger.exception("Unhandled request error request_id=%s", request_id)
            response = JSONResponse(status_code=500, content={"detail": "Internal server error"})
        response.headers["X-Request-ID"] = request_id
        response.headers["Cache-Control"] = "no-store"
        logger.info(
            "request_id=%s method=%s path=%s status=%s duration_ms=%.1f",
            request_id, request.method, getattr(request.scope.get("route"), "path", "unmatched"),
            response.status_code, (perf_counter() - started) * 1000,
        )
        return response

    app.add_middleware(
        CORSMiddleware,
        allow_origins=config.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "DELETE"],
        allow_headers=["Accept", "Content-Type", "Authorization"],
        expose_headers=["X-Request-ID"],
    )

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request, error):
        # Do not echo rejected fields such as accidentally submitted passwords.
        return JSONResponse(status_code=422, content={
            "detail": "Invalid request. Check the selected configuration and supported fields."
        })

    app.include_router(target_router)
    app.include_router(scan_router)
    app.include_router(review_router)
    app.include_router(dashboard_router)
    app.include_router(benchmark_router)
    app.include_router(firewall_router)
    app.include_router(rag_test_router)
    app.include_router(llm_scan_router)

    @app.get("/api/health", tags=["Health"])
    def health():
        payload = {
            "service": "PromptShield AI",
            "version": app.version,
            "environment": config.environment,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        try:
            check_database(config.database_path)
        except (OSError, sqlite3.Error):
            logger.exception("Health check failed: SQLite is unavailable")
            return JSONResponse(
                status_code=503,
                content={**payload, "status": "error", "database": "unavailable"},
                headers={"Cache-Control": "no-store"},
            )
        return JSONResponse(
            content={**payload, "status": "ok", "database": "connected"},
            headers={"Cache-Control": "no-store"},
        )

    return app


app = create_app()
