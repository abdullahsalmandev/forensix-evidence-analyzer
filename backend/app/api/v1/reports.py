from typing import Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException, Request, Response

from app.api.v1.cases import CSRF, PageNumber, PageSize, Reader, Writer, count_rows
from app.models.common import UserRole
from app.models.reporting import Report
from app.repositories.reports import reports
from app.schemas.cases import Page
from app.schemas.reports import ReportRequest, ReportVerification, ReportView
from app.security.cases import EDITABLE, authorized_case
from app.security.dependencies import Database
from app.services.custody import append
from app.services.reports import get_report, queue, read_artifact, report_view, verify_output

router = APIRouter(prefix="/cases/{case_id}/reports", tags=["Reports"])


@router.post("", status_code=202, dependencies=CSRF)
def start(
    case_id: UUID, db: Database, actor: Writer, request: Request, payload: ReportRequest
) -> ReportView:
    case = authorized_case(db, actor, case_id, content=True)
    if actor.role != UserRole.INVESTIGATOR:
        raise HTTPException(403)
    if case.status not in EDITABLE:
        raise HTTPException(409)
    return queue(db, case, actor, payload, request.app.state.settings.forensix_custody_key)


@router.get("")
def listing(
    case_id: UUID,
    db: Database,
    actor: Reader,
    page: PageNumber = 1,
    page_size: PageSize = 20,
) -> Page[ReportView]:
    authorized_case(db, actor, case_id, content=True)
    stmt = reports(case_id)
    rows = db.execute(
        stmt.order_by(Report.version.desc()).offset((page - 1) * page_size).limit(page_size)
    )
    return Page(
        items=[report_view(*row) for row in rows],
        total=count_rows(db, stmt.with_only_columns(Report.id)),
        page=page,
        page_size=page_size,
    )


@router.get("/{report_id}")
def detail(case_id: UUID, report_id: UUID, db: Database, actor: Reader) -> ReportView:
    authorized_case(db, actor, case_id, content=True)
    return report_view(*get_report(db, case_id, report_id))


def published(db: Database, case_id: UUID, report_id: UUID):
    report, job, output = get_report(db, case_id, report_id)
    if output is None or output.attempt != job.attempts or job.state != "COMPLETED":
        raise HTTPException(409)
    return report, output


@router.get("/{report_id}/verify")
def verify(
    case_id: UUID, report_id: UUID, db: Database, actor: Reader, request: Request
) -> ReportVerification:
    authorized_case(db, actor, case_id, content=True)
    return verify_output(
        request.app.state.settings.forensix_derived_root, *published(db, case_id, report_id)
    )


@router.post("/{report_id}/download/{format_}", dependencies=CSRF)
def download(
    case_id: UUID,
    report_id: UUID,
    db: Database,
    actor: Writer,
    request: Request,
    format_: Literal["html", "pdf"],
) -> Response:
    authorized_case(db, actor, case_id, content=True)
    report, output = published(db, case_id, report_id)
    try:
        data = read_artifact(
            request.app.state.settings.forensix_derived_root, report, output, format_
        )
    except OSError:
        raise HTTPException(503) from None
    except ValueError:
        raise HTTPException(409) from None
    digest = output.html_digest if format_ == "html" else output.pdf_digest
    append(
        db,
        case_id,
        actor.id,
        "REPORT_EXPORTED",
        {
            "report_id": str(report.id),
            "version": report.version,
            "format": format_,
            "sha256": digest,
        },
    )
    db.commit()
    return Response(
        data,
        media_type="text/html; charset=utf-8" if format_ == "html" else "application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="forensix-{report.id}.{format_}"',
            "X-Content-Type-Options": "nosniff",
        },
    )
