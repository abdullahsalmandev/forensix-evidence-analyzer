import hashlib
import hmac
import re
import secrets
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import jwt

from app.security.config import AuthSettings

OPAQUE = re.compile(r"[A-Za-z0-9_-]{43}")


def opaque_token() -> str:
    return secrets.token_urlsafe(32)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def keyed_digest(settings: AuthSettings, purpose: str, value: str) -> str:
    return hmac.new(settings.key, f"{purpose}:{value}".encode(), hashlib.sha256).hexdigest()


def access_token(
    settings: AuthSettings, user_id: UUID, session_id: UUID, expires_at: datetime
) -> str:
    now = datetime.now(UTC)
    expiry = min(expires_at, now + timedelta(seconds=settings.access_seconds))
    return jwt.encode(
        {
            "sub": str(user_id),
            "sid": str(session_id),
            "jti": str(uuid4()),
            "iat": int(now.timestamp()),
            "exp": int(expiry.timestamp()),
            "iss": settings.issuer,
            "aud": settings.audience,
            "typ": "access",
        },
        settings.key,
        algorithm="HS256",
    )


def decode_access(settings: AuthSettings, token: str) -> tuple[UUID, UUID] | None:
    if len(token) > 2048:
        return None
    try:
        claims = jwt.decode(
            token,
            settings.key,
            algorithms=["HS256"],
            issuer=settings.issuer,
            audience=settings.audience,
            options={
                "require": ["sub", "sid", "jti", "iat", "exp", "iss", "aud", "typ"],
                "strict_aud": True,
            },
        )
        iat, exp = claims["iat"], claims["exp"]
        if (
            claims["typ"] != "access"
            or type(iat) is not int
            or type(exp) is not int
            or not 0 < exp - iat <= settings.access_seconds
        ):
            return None
        UUID(claims["jti"])
        return UUID(claims["sub"]), UUID(claims["sid"])
    except (jwt.InvalidTokenError, ValueError, TypeError, AttributeError, OverflowError):
        return None
