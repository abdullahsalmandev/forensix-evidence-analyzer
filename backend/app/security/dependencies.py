from dataclasses import dataclass
from typing import Annotated
from uuid import UUID

from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.session import get_session
from app.models import AuthSession, User
from app.models.common import AuditOutcome, UserRole
from app.security.browser import ACCESS, read_cookie, settings_for
from app.security.tokens import decode_access
from app.services.authentication import audit, now_utc, session_valid

Database = Annotated[Session, Depends(get_session)]


@dataclass
class Principal:
    user: User
    session: AuthSession


def get_current_session(request: Request, db: Database) -> Principal:
    claims = decode_access(settings_for(request), read_cookie(request, ACCESS))
    if claims is None:
        raise HTTPException(401)
    user_id, session_id = claims
    row = db.execute(
        select(User, AuthSession)
        .join(AuthSession, AuthSession.user_id == User.id)
        .where(User.id == user_id, AuthSession.id == session_id)
    ).one_or_none()
    if row is None or not session_valid(row[0], row[1], now_utc()):
        raise HTTPException(401)
    return Principal(*row)


Authenticated = Annotated[Principal, Depends(get_current_session)]


def get_current_user(principal: Authenticated) -> User:
    return principal.user


def denied(request: Request, db: Session, principal: Principal) -> None:
    audit(
        db,
        "AUTHORIZATION_DENIED",
        UUID(request.state.request_id),
        actor=principal.user.id,
        outcome=AuditOutcome.DENIED,
        details={"reason_code": "ROLE_REQUIRED"},
    )
    db.commit()
    raise HTTPException(403)


def require_authenticated_user(
    request: Request, db: Database, principal: Authenticated
) -> Principal:
    if principal.user.must_change_password:
        denied(request, db, principal)
    return principal


Unrestricted = Annotated[Principal, Depends(require_authenticated_user)]


def require_role(*roles: UserRole):
    def check(request: Request, db: Database, principal: Unrestricted) -> Principal:
        if principal.user.role not in roles:
            denied(request, db, principal)
        return principal

    return check


require_administrator = require_role(UserRole.ADMINISTRATOR)
Administrator = Annotated[Principal, Depends(require_administrator)]
