from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import select, text
from sqlalchemy.orm import Session, defer

from app.models import AuthSession, Case, CaseMember, User
from app.models.common import CaseStatus, UserRole
from app.security.dependencies import Principal
from app.services.authentication import lock_user, now_utc, session_valid

ASSIGNABLE = (UserRole.INVESTIGATOR, UserRole.REVIEWER)
EDITABLE = (CaseStatus.OPEN, CaseStatus.UNDER_ANALYSIS, CaseStatus.UNDER_REVIEW)
TRANSITIONS = {
    (UserRole.INVESTIGATOR, CaseStatus.OPEN): (CaseStatus.UNDER_ANALYSIS,),
    (UserRole.INVESTIGATOR, CaseStatus.UNDER_ANALYSIS): (CaseStatus.UNDER_REVIEW,),
    (UserRole.REVIEWER, CaseStatus.UNDER_REVIEW): (CaseStatus.UNDER_ANALYSIS, CaseStatus.CLOSED),
    (UserRole.ADMINISTRATOR, CaseStatus.CLOSED): (CaseStatus.UNDER_ANALYSIS, CaseStatus.ARCHIVED),
}


def guard_case_session(db: Session, principal: Principal, *, write: bool) -> User:
    # The exclusive advisory lock is also used by user administration. Case readers hold
    # its shared form through their last nested query so assignments cannot change mid-read.
    statement = (
        "SELECT pg_advisory_xact_lock(189472031, 5)"
        if write
        else "SELECT pg_advisory_xact_lock_shared(189472031, 5)"
    )
    db.execute(text(statement))
    uid = principal.user.id
    user = lock_user(db, uid) if write else db.get(User, uid, populate_existing=True)
    session = db.get(AuthSession, principal.session.id, populate_existing=True)
    if user is None or session is None or not session_valid(user, session, now_utc()):
        raise HTTPException(401)
    if user.must_change_password:
        raise HTTPException(403)
    return user


def visible_cases(user: User):
    if user.role == UserRole.ADMINISTRATOR:
        return select(Case).options(defer(Case.description, raiseload=True))
    membership = (
        select(CaseMember.id)
        .where(
            CaseMember.case_id == Case.id,
            CaseMember.user_id == user.id,
            CaseMember.revoked_at.is_(None),
        )
        .exists()
    )
    return select(Case).options(defer(Case.description, raiseload=True)).where(membership)


def authorized_case(db: Session, user: User, case_id: UUID, *, content: bool = False) -> Case:
    """Use after guard_case_session for case-scoped and future content endpoints."""
    if content and user.role not in ASSIGNABLE:
        raise HTTPException(404)
    case = db.scalar(visible_cases(user).where(Case.id == case_id))
    if case is None:
        raise HTTPException(404)
    return case


def require_admin(user: User) -> None:
    if user.role != UserRole.ADMINISTRATOR:
        raise HTTPException(403)


def require_editable(case: Case) -> None:
    if case.status not in EDITABLE:
        raise HTTPException(409)


def can_edit_case(user: User, case: Case) -> bool:
    if user.role == UserRole.ADMINISTRATOR:
        return case.status in EDITABLE
    return user.role == UserRole.INVESTIGATOR and case.status in (
        CaseStatus.OPEN,
        CaseStatus.UNDER_ANALYSIS,
    )
