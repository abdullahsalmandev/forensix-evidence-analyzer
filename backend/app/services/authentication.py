from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import delete, func, insert, select, text, update
from sqlalchemy.orm import Session, undefer

from app.models import AuthSession, LoginThrottle, RefreshHistory, SecurityAuditEvent, User
from app.models.common import AuditOutcome
from app.security.config import AuthSettings
from app.security.tokens import keyed_digest, opaque_token, token_digest


def now_utc() -> datetime:
    return datetime.now(UTC)


def audit(
    db: Session,
    event: str,
    request_id: UUID | None = None,
    *,
    actor: UUID | None = None,
    outcome: AuditOutcome = AuditOutcome.SUCCESS,
    target_type: str | None = None,
    target: UUID | None = None,
    details: dict[str, str] | None = None,
) -> None:
    db.execute(
        insert(SecurityAuditEvent.__table__),
        {
            "event_type": event,
            "outcome": outcome,
            "request_id": request_id,
            "actor_id": actor,
            "target_type": target_type,
            "target_id": target,
            "details": details or {},
        },
    )


def user_by_name(db: Session, username: str) -> User | None:
    return db.scalar(
        select(User)
        .options(undefer(User.password_hash))
        .where(func.lower(User.username.collate("C")) == username.lower())
    )


def lock_user(db: Session, user_id: UUID) -> User | None:
    return db.scalar(
        select(User)
        .where(User.id == user_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )


def session_valid(user: User, session: AuthSession, now: datetime) -> bool:
    return (
        user.is_active
        and session.revoked_at is None
        and session.expires_at > now
        and (user.password_changed_at is None or session.created_at >= user.password_changed_at)
    )


def session_by_refresh(db: Session, digest: str) -> AuthSession | None:
    session = db.scalar(select(AuthSession).where(AuthSession.refresh_token_hash == digest))
    if session is not None:
        return session
    session_id = db.scalar(select(RefreshHistory.session_id).where(RefreshHistory.digest == digest))
    return db.get(AuthSession, session_id) if session_id is not None else None


def lock_refresh(db: Session, digest: str) -> tuple[User, AuthSession] | None:
    candidate = session_by_refresh(db, digest)
    if candidate is None:
        return None
    user = lock_user(db, candidate.user_id)
    session = db.scalar(
        select(AuthSession)
        .options(undefer(AuthSession.refresh_token_hash))
        .where(AuthSession.id == candidate.id)
        .execution_options(populate_existing=True)
    )
    if user is None or session is None:
        return None
    return user, session


def new_session(db: Session, user: User, settings: AuthSettings) -> tuple[AuthSession, str]:
    token = opaque_token()
    now = now_utc()
    session = AuthSession(
        user_id=user.id,
        refresh_token_hash=token_digest(token),
        created_at=now,
        last_used_at=now,
        expires_at=now + timedelta(seconds=settings.refresh_seconds),
    )
    db.add(session)
    db.flush()
    return session, token


def rotate_refresh(db: Session, session: AuthSession, now: datetime) -> str:
    token = opaque_token()
    db.add(
        RefreshHistory(
            digest=session.refresh_token_hash, session_id=session.id, expires_at=session.expires_at
        )
    )
    session.refresh_token_hash = token_digest(token)
    session.last_used_at = now
    db.execute(delete(RefreshHistory).where(RefreshHistory.expires_at <= now))
    return token


def revoke_sessions(
    db: Session, user_id: UUID, reason: str, session_id: UUID | None = None
) -> None:
    statement = update(AuthSession).where(
        AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None)
    )
    if session_id is not None:
        statement = statement.where(AuthSession.id == session_id)
    db.execute(statement.values(revoked_at=now_utc(), revocation_reason=reason))


def admit_login(db: Session, settings: AuthSettings, username: str, peer: str) -> int:
    """Return seconds to retry, or reserve one attempt across each bucket."""
    db.execute(text("SELECT pg_advisory_xact_lock(189472031, 4)"))
    now = now_utc()
    cutoff = now - timedelta(seconds=settings.throttle_seconds)
    db.execute(delete(LoginThrottle).where(LoginThrottle.window_started_at <= cutoff))
    db.execute(delete(RefreshHistory).where(RefreshHistory.expires_at <= now))

    buckets = [
        ("global", "*", settings.global_limit),
        ("network", peer, settings.network_limit),
        ("account", username.lower(), settings.account_limit),
    ]
    attempts = []
    for bucket, value, limit in buckets:
        key = keyed_digest(settings, f"throttle-{bucket}", value)
        row = db.get(LoginThrottle, key)
        if row is not None and row.attempts >= limit:
            return max(1, int((row.window_started_at - cutoff).total_seconds()) + 1)
        attempts.append((key, row))

    for key, row in attempts:
        if row is None:
            db.add(LoginThrottle(key=key, window_started_at=now, attempts=1))
        else:
            row.attempts += 1
    return 0
