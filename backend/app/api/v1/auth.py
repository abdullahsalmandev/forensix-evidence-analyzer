from datetime import timedelta
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import select

from app.models import AuthSession
from app.models.common import AuditOutcome
from app.schemas.auth import LoginInput, PasswordChange, SessionProfile, UserProfile
from app.security.browser import (
    ACCESS,
    REFRESH,
    clear_credentials,
    csrf_token,
    read_cookie,
    require_csrf,
    set_credentials,
    settings_for,
)
from app.security.dependencies import Authenticated, Database, Unrestricted, denied
from app.security.passwords import hash_password, needs_rehash, password_allowed, verify_password
from app.security.tokens import OPAQUE, decode_access, token_digest
from app.services.authentication import (
    admit_login,
    audit,
    lock_refresh,
    lock_user,
    new_session,
    now_utc,
    revoke_sessions,
    rotate_refresh,
    session_valid,
    user_by_name,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])
csrf = [Depends(require_csrf)]


def event(request: Request, db: Database, name: str, **values) -> None:
    audit(db, name, UUID(request.state.request_id), **values)


def locked_principal(principal: Authenticated, db: Database):
    user = lock_user(db, principal.user.id)
    session = db.get(AuthSession, principal.session.id, populate_existing=True)
    if user is None or session is None or not session_valid(user, session, now_utc()):
        raise HTTPException(401)
    return user, session


@router.get("/csrf")
def csrf_initialize(request: Request, response: Response) -> dict[str, str]:
    return {"token": csrf_token(request, response)}


@router.post("/login", dependencies=csrf)
def login(payload: LoginInput, request: Request, response: Response, db: Database) -> UserProfile:
    settings = settings_for(request)
    retry = admit_login(
        db, settings, payload.username, request.client.host if request.client else ""
    )
    if retry:
        event(request, db, "LOGIN_THROTTLED", outcome=AuditOutcome.DENIED)
        db.commit()
        raise HTTPException(429, headers={"Retry-After": str(retry)})
    db.commit()

    user = user_by_name(db, payload.username)
    user_id = user.id if user else None
    digest = user.password_hash if user else request.app.state.dummy_hash
    db.rollback()
    password = payload.password.get_secret_value()
    verified = verify_password(password, digest)
    replacement = hash_password(password) if verified and user_id and needs_rehash(digest) else None
    user = lock_user(db, user_id) if verified and user_id else None
    if user is None or not user.is_active or user.password_hash != digest:
        event(
            request,
            db,
            "LOGIN_FAILED",
            outcome=AuditOutcome.FAILURE,
            details={"reason_code": "INVALID_CREDENTIALS"},
        )
        db.commit()
        raise HTTPException(401)
    if replacement is not None:
        user.password_hash = replacement
    user.last_login_at = now_utc()
    session, token = new_session(db, user, settings)
    event(request, db, "LOGIN_SUCCEEDED", actor=user.id, target_type="USER", target=user.id)
    event(
        request, db, "SESSION_CREATED", actor=user.id, target_type="AUTH_SESSION", target=session.id
    )
    profile = UserProfile.model_validate(user)
    db.commit()
    set_credentials(response, settings, session, token)
    return profile


@router.post("/refresh", dependencies=csrf)
def refresh(request: Request, response: Response, db: Database) -> UserProfile:
    token = read_cookie(request, REFRESH)
    if not OPAQUE.fullmatch(token):
        raise HTTPException(401)
    digest = token_digest(token)
    match = lock_refresh(db, digest)
    if match is None:
        raise HTTPException(401)
    user, session = match
    now = now_utc()
    if not session_valid(user, session, now):
        raise HTTPException(401)
    if session.refresh_token_hash != digest:
        revoke_sessions(db, user.id, "SESSION_REUSE", session.id)
        event(
            request,
            db,
            "REFRESH_TOKEN_REUSE_DETECTED",
            actor=user.id,
            target_type="AUTH_SESSION",
            target=session.id,
            outcome=AuditOutcome.DENIED,
            details={"reason_code": "SESSION_REUSE"},
        )
        event(
            request,
            db,
            "SESSION_REVOKED",
            actor=user.id,
            target_type="AUTH_SESSION",
            target=session.id,
            details={"reason_code": "SESSION_REUSE"},
        )
        db.commit()
        raise HTTPException(401)

    if session.expires_at - now < timedelta(seconds=1):
        raise HTTPException(401)
    replacement = rotate_refresh(db, session, now)
    profile = UserProfile.model_validate(user)
    db.commit()
    set_credentials(response, settings_for(request), session, replacement)
    return profile


@router.post("/logout", dependencies=csrf, status_code=204)
def logout(request: Request, response: Response, db: Database) -> None:
    token = read_cookie(request, REFRESH)
    match = lock_refresh(db, token_digest(token)) if OPAQUE.fullmatch(token) else None
    if match is None:
        claims = decode_access(settings_for(request), read_cookie(request, ACCESS))
        if claims:
            user_id, session_id = claims
            user = lock_user(db, user_id)
            session = db.get(AuthSession, session_id, populate_existing=True)
            if user and session and session.user_id == user_id:
                match = user, session
    if match:
        user, session = match
        if session.revoked_at is None:
            revoke_sessions(db, user.id, "SIGNED_OUT", session.id)
            for name in ("LOGOUT", "SESSION_REVOKED"):
                event(
                    request, db, name, actor=user.id, target_type="AUTH_SESSION", target=session.id
                )
        db.commit()
    clear_credentials(response, settings_for(request))


@router.post("/logout-all", dependencies=csrf, status_code=204)
def logout_all(
    request: Request, response: Response, db: Database, principal: Authenticated
) -> None:
    user, _ = locked_principal(principal, db)
    revoke_sessions(db, user.id, "SIGNED_OUT")
    event(request, db, "LOGOUT_ALL", actor=user.id, target_type="USER", target=user.id)
    db.commit()
    clear_credentials(response, settings_for(request))


@router.get("/me")
def me(principal: Authenticated) -> UserProfile:
    return UserProfile.model_validate(principal.user)


@router.post("/change-password", dependencies=csrf, status_code=204)
def change_password(
    payload: PasswordChange,
    request: Request,
    response: Response,
    db: Database,
    principal: Authenticated,
) -> None:
    password = payload.new_password.get_secret_value()
    current = payload.current_password.get_secret_value()
    if not password_allowed(password) or current == password:
        raise HTTPException(422)
    # Keep Argon2 work outside the row lock and recheck the digest after acquiring it.
    digest = principal.user.password_hash
    valid = verify_password(current, digest)
    replacement = hash_password(password) if valid else None
    user, _ = locked_principal(principal, db)
    if replacement is None or user.password_hash != digest:
        event(request, db, "PASSWORD_CHANGED", actor=user.id, outcome=AuditOutcome.FAILURE)
        db.commit()
        raise HTTPException(401)
    user.password_hash = replacement
    user.password_changed_at = now_utc()
    user.must_change_password = False
    revoke_sessions(db, user.id, "PASSWORD_CHANGED")
    event(request, db, "PASSWORD_CHANGED", actor=user.id, target_type="USER", target=user.id)
    db.commit()
    clear_credentials(response, settings_for(request))


@router.get("/sessions")
def sessions(db: Database, principal: Unrestricted) -> list[SessionProfile]:
    records = db.scalars(
        select(AuthSession)
        .where(
            AuthSession.user_id == principal.user.id,
            AuthSession.revoked_at.is_(None),
            AuthSession.expires_at > now_utc(),
        )
        .order_by(AuthSession.created_at.desc())
    )
    return [
        SessionProfile(
            id=row.id,
            created_at=row.created_at,
            expires_at=row.expires_at,
            last_used_at=row.last_used_at,
            current=row.id == principal.session.id,
        )
        for row in records
    ]


@router.delete("/sessions/{session_id}", dependencies=csrf, status_code=204)
def revoke(
    session_id: UUID,
    request: Request,
    response: Response,
    db: Database,
    principal: Authenticated,
) -> None:
    user, current = locked_principal(principal, db)
    if user.must_change_password:
        denied(request, db, principal)
    target = db.get(AuthSession, session_id)
    if target is None or target.user_id != user.id:
        raise HTTPException(404)
    if target.revoked_at is None:
        revoke_sessions(db, user.id, "SIGNED_OUT", session_id)
        event(
            request,
            db,
            "SESSION_REVOKED",
            actor=user.id,
            target_type="AUTH_SESSION",
            target=session_id,
        )
    db.commit()
    if current.id == session_id:
        clear_credentials(response, settings_for(request))
