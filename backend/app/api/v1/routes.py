import logging

from fastapi import APIRouter, HTTPException, Request
from sqlalchemy.exc import SQLAlchemyError

from app.core.config import APPLICATION, VERSION
from app.db.session import check_connection
from app.schemas.system import ErrorResponse, Health, Readiness, SystemInfo

router = APIRouter(prefix="/api/v1")
logger = logging.getLogger("forensix.api")


@router.get("/health", tags=["Health"])
def health() -> Health:
    return Health(version=VERSION)


@router.get("/health/ready", tags=["Health"], responses={503: {"model": ErrorResponse}})
def readiness(request: Request) -> Readiness:
    try:
        check_connection(request.app.state.engine)
    except SQLAlchemyError as exc:
        logger.warning(
            "database_unavailable",
            extra={"request_id": request.state.request_id, "error_type": type(exc).__name__},
        )
        raise HTTPException(status_code=503) from None
    return Readiness()


@router.get("/system/info", tags=["System"])
def system_info() -> SystemInfo:
    return SystemInfo(name=APPLICATION, version=VERSION)
