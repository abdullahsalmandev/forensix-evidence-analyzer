from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    String,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.db.names import APP_SCHEMA
from app.models.common import Timestamps, UserRole, UUIDKey, allowed_values


class User(UUIDKey, Timestamps, Base):
    __tablename__ = "users"
    __table_args__ = (
        allowed_values("role", UserRole),
        CheckConstraint("username ~ '^[A-Za-z0-9._-]{3,64}$'", name="username_format"),
        CheckConstraint("email ~ '^[!-~]+@[!-~]+$' AND email !~ '@.*@'", name="email_format"),
        CheckConstraint("display_name ~ '[^[:space:]]'", name="display_name_nonblank"),
        CheckConstraint(
            "password_hash ~ '^[$]argon2id[$]v=19[$]m=[0-9]+,t=[0-9]+,p=[0-9]+"
            "[$][A-Za-z0-9+/]{16,}[$][A-Za-z0-9+/]{32,}$'",
            name="password_hash_format",
        ),
        CheckConstraint("updated_at >= created_at", name="updated_after_creation"),
        CheckConstraint("last_login_at >= created_at", name="login_after_creation"),
        CheckConstraint("password_changed_at >= created_at", name="password_after_creation"),
        Index(
            "uq_users_username_normalized", func.lower(text('username COLLATE "C"')), unique=True
        ),
        Index("uq_users_email_normalized", func.lower(text('email COLLATE "C"')), unique=True),
        Index("ix_users_role_active", "role", "is_active"),
    )

    username: Mapped[str] = mapped_column(String(64), nullable=False)
    email: Mapped[str] = mapped_column(String(254), nullable=False)
    display_name: Mapped[str] = mapped_column(String(160), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(512), nullable=False, deferred=True)
    must_change_password: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    role: Mapped[UserRole] = mapped_column(Enum(UserRole, native_enum=False, length=16))
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    password_changed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class AuthSession(UUIDKey, Base):
    __tablename__ = "auth_sessions"
    __table_args__ = (
        CheckConstraint("refresh_token_hash ~ '^[0-9a-f]{64}$'", name="refresh_digest_format"),
        CheckConstraint("expires_at > created_at", name="expiration_after_creation"),
        CheckConstraint(
            "last_used_at BETWEEN created_at AND expires_at", name="last_use_in_session"
        ),
        CheckConstraint("revoked_at >= created_at", name="revocation_after_creation"),
        CheckConstraint(
            "revocation_reason IS NULL OR revoked_at IS NOT NULL", name="reason_after_revocation"
        ),
        Index("ix_auth_sessions_user_id", "user_id"),
        Index("ix_auth_sessions_expires_at", "expires_at"),
        Index(
            "ix_auth_sessions_active_user_expiry",
            "user_id",
            "expires_at",
            postgresql_where=text("revoked_at IS NULL"),
        ),
    )

    user_id: Mapped[UUID] = mapped_column(
        ForeignKey(f"{APP_SCHEMA}.users.id", ondelete="RESTRICT"), nullable=False
    )
    refresh_token_hash: Mapped[str] = mapped_column(
        String(64), nullable=False, unique=True, deferred=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revocation_reason: Mapped[str | None] = mapped_column(String(120), nullable=True)

    user: Mapped[User] = relationship()
