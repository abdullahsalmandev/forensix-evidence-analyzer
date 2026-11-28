from sqlalchemy import text
from sqlalchemy.orm import Session

from app.models import User
from app.schemas.auth import UserCreate
from app.services.authentication import now_utc


def lock_administration(db: Session) -> None:
    db.execute(text("SELECT pg_advisory_xact_lock(189472031, 5)"))


def add_user(db: Session, payload: UserCreate, digest: str, *, temporary: bool) -> User:
    now = now_utc()
    user = User(
        username=payload.username,
        display_name=payload.display_name,
        email=payload.email,
        role=payload.role,
        password_hash=digest,
        must_change_password=temporary,
        created_at=now,
        updated_at=now,
    )
    db.add(user)
    db.flush()
    return user
