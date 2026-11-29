import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from http import HTTPStatus
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.orm import sessionmaker
from starlette.exceptions import HTTPException
from starlette.middleware.base import RequestResponseEndpoint
from starlette.responses import Response

from app.api.v1 import (
    analysis,
    auth,
    cases,
    evidence,
    examination,
    findings,
    investigation,
    reports,
    users,
)
from app.api.v1.routes import router
from app.core.config import APPLICATION, VERSION, Settings
from app.core.logging import configure_logging
from app.db.session import build_engine
from app.schemas.system import ErrorDetail, ErrorResponse
from app.security.config import AuthSettings
from app.security.passwords import create_dummy_hash

logger = logging.getLogger("forensix.api")


def error_response(
    request: Request, status: int, headers: dict[str, str] | None = None
) -> JSONResponse:
    reason = HTTPStatus(status)
    payload = ErrorResponse(
        error=ErrorDetail(
            code=reason.name.lower(), message=reason.phrase, request_id=request.state.request_id
        )
    )
    return JSONResponse(payload.model_dump(), status_code=status, headers=headers)


def create_app(
    settings: Settings | None = None,
    auth_settings: AuthSettings | None = None,
) -> FastAPI:
    settings = settings if settings is not None else Settings()

    auth_settings = auth_settings if auth_settings is not None else AuthSettings()
    if auth_settings.signing_secret == settings.database_password:
        raise ValueError("Authentication and database credentials must differ")

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        configure_logging()
        engine = build_engine(settings)
        app.state.auth_settings = auth_settings
        app.state.dummy_hash = create_dummy_hash()
        app.state.engine = engine
        app.state.session_factory = sessionmaker(
            bind=engine, autoflush=False, expire_on_commit=False
        )
        logger.info("api_started")
        try:
            yield
        finally:
            engine.dispose()
            logger.info("api_stopped")

    app = FastAPI(title=APPLICATION, version=VERSION, lifespan=lifespan)
    app.state.settings = settings
    app.include_router(router)
    app.include_router(auth.router, prefix="/api/v1")
    app.include_router(users.router, prefix="/api/v1")
    app.include_router(cases.router, prefix="/api/v1")
    app.include_router(cases.dashboard_router, prefix="/api/v1")
    app.include_router(evidence.router, prefix="/api/v1")
    app.include_router(analysis.router, prefix="/api/v1")
    app.include_router(examination.router, prefix="/api/v1")
    app.include_router(examination.catalog, prefix="/api/v1")
    app.include_router(investigation.router, prefix="/api/v1")
    app.include_router(findings.router, prefix="/api/v1")
    app.include_router(reports.router, prefix="/api/v1")

    @app.middleware("http")
    async def correlate(request: Request, call_next: RequestResponseEndpoint) -> Response:
        request_id = str(uuid4())
        request.state.request_id = request_id
        try:
            response = await call_next(request)
        except Exception as exc:
            logger.error(
                "request_failed",
                extra={"request_id": request_id, "error_type": type(exc).__name__},
            )
            response = error_response(request, 500)
        response.headers["X-Request-ID"] = request_id
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        logger.info(
            "request_completed",
            extra={
                "request_id": request_id,
                "method": request.method,
                "status": response.status_code,
            },
        )
        return response

    @app.exception_handler(HTTPException)
    async def handle_http_error(request: Request, exc: HTTPException) -> JSONResponse:
        return error_response(request, exc.status_code, exc.headers)

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request, _exc: RequestValidationError
    ) -> JSONResponse:
        return error_response(request, 422)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.forensix_cors_origins,
        allow_methods=["GET"],
        allow_headers=["Accept"],
        expose_headers=["X-Request-ID"],
    )
    return app
