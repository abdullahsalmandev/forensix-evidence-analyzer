import hmac
import time
from datetime import UTC, datetime

from fastapi import HTTPException, Request, Response

from app.models.identity import AuthSession
from app.security.config import AuthSettings
from app.security.tokens import OPAQUE, access_token, keyed_digest, opaque_token

ACCESS = "forensix_access"
REFRESH = "forensix_refresh"
CSRF = "forensix_csrf"
ACCESS_PATH = "/api/v1"
REFRESH_PATH = "/api/v1/auth"


def settings_for(request: Request) -> AuthSettings:
    return request.app.state.auth_settings


def cookie_name(settings: AuthSettings, name: str) -> str:
    if not settings.secure:
        return name
    return "__Host-" + name


def read_cookie(request: Request, name: str) -> str:
    return request.cookies.get(cookie_name(settings_for(request), name), "")


def set_cookie(
    response: Response, settings: AuthSettings, name: str, value: str, path: str, age: int
) -> None:
    response.set_cookie(
        cookie_name(settings, name),
        value,
        path="/" if settings.secure else path,
        max_age=age,
        httponly=True,
        secure=settings.secure,
        samesite="strict",
    )


def set_credentials(
    response: Response, settings: AuthSettings, session: AuthSession, refresh: str
) -> None:
    ttl = max(0, int((session.expires_at - datetime.now(UTC)).total_seconds()))
    access = access_token(settings, session.user_id, session.id, session.expires_at)
    set_cookie(response, settings, ACCESS, access, ACCESS_PATH, min(ttl, settings.access_seconds))
    set_cookie(response, settings, REFRESH, refresh, REFRESH_PATH, ttl)


def clear_credentials(response: Response, settings: AuthSettings) -> None:
    set_cookie(response, settings, ACCESS, "", ACCESS_PATH, 0)
    set_cookie(response, settings, REFRESH, "", REFRESH_PATH, 0)


def origin_check(request: Request, *, required: bool) -> None:
    origin = request.headers.get("origin")
    if (
        (required or origin is not None)
        and origin != settings_for(request).origin
        or request.headers.get("sec-fetch-site") == "cross-site"
    ):
        raise HTTPException(403)


def csrf_token(request: Request, response: Response) -> str:
    origin_check(request, required=False)
    settings = settings_for(request)
    nonce = read_cookie(request, CSRF)
    if not OPAQUE.fullmatch(nonce):
        nonce = opaque_token()
    set_cookie(response, settings, CSRF, nonce, "/", settings.csrf_seconds)
    expires = int(time.time()) + settings.csrf_seconds
    return f"{expires}.{keyed_digest(settings, 'csrf', f'{nonce}:{expires}')}"


def require_csrf(request: Request) -> None:
    origin_check(request, required=True)
    nonce = read_cookie(request, CSRF)
    token = request.headers.get("x-csrf-token", "")
    expiration, _, signature = token.partition(".")
    if (
        not OPAQUE.fullmatch(nonce)
        or len(signature) != 64
        or not signature.isascii()
        or len(expiration) != 10
        or not expiration.isascii()
        or not expiration.isdecimal()
        or int(expiration) <= int(time.time())
    ):
        raise HTTPException(403)
    expected = keyed_digest(settings_for(request), "csrf", f"{nonce}:{expiration}")
    if not hmac.compare_digest(signature, expected):
        raise HTTPException(403)
