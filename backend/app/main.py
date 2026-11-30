"""FastAPI health service with startup initialization and request logging."""

import logging
import sqlite3
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from time import perf_counter
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .config import Settings
from .database import check_database, initialize_database

logger = logging.getLogger("promptshield")


def create_app(settings: Settings | None = None) -> FastAPI:
    config = settings or Settings()
    logging.basicConfig(
        level=config.log_level,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    logger.setLevel(config.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        try:
            initialize_database(config.database_path)
        except (OSError, sqlite3.Error):
            logger.exception("SQLite initialization failed; application startup aborted")
            raise
        logger.info("PromptShield AI started environment=%s sqlite=initialized", config.environment)
        yield
        logger.info("PromptShield AI stopped")

    app = FastAPI(title="PromptShield AI", version="0.1.0", lifespan=lifespan)
    app.state.settings = config

    @app.middleware("http")
    async def log_requests(request: Request, call_next):
        request_id = uuid4().hex
        started = perf_counter()
        try:
            response = await call_next(request)
        except Exception:
            # Log the traceback locally, without returning internal details to clients.
            logger.exception("Unhandled request error request_id=%s", request_id)
            response = JSONResponse(status_code=500, content={"detail": "Internal server error"})
        response.headers["X-Request-ID"] = request_id
        logger.info(
            "request_id=%s method=%s path=%s status=%s duration_ms=%.1f",
            request_id, request.method, request.url.path,
            response.status_code, (perf_counter() - started) * 1000,
        )
        return response

    app.add_middleware(
        CORSMiddleware,
        allow_origins=config.cors_origins,
        allow_credentials=False,
        allow_methods=["GET"],
        allow_headers=["Accept", "Content-Type"],
        expose_headers=["X-Request-ID"],
    )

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
