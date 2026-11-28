from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError

from app.api.v1.auth import event, locked_principal
from app.models import User
from app.models.common import UserRole
from app.schemas.auth import PasswordReset, UserCreate, UserEdit, UserPage, UserProfile
from app.security.browser import require_csrf
from app.security.dependencies import Administrator, Database, denied
from app.security.passwords import hash_password, password_allowed
from app.services.authentication import lock_user, now_utc, revoke_sessions
from app.services.cases import invalidate_assignments
from app.services.users import add_user, lock_administration

router = APIRouter(prefix="/users", tags=["User administration"])
csrf = [Depends(require_csrf)]


def administrative_actor(request: Request, db: Database, principal: Administrator) -> User:
    lock_administration(db)
    user, _ = locked_principal(principal, db)
    if user.role != UserRole.ADMINISTRATOR or user.must_change_password:
        denied(request, db, principal)
    return user


def commit_user(db: Database) -> None:
    try:
        db.commit()
    except IntegrityError as error:
        if error.orig.sqlstate == "23505":
            raise HTTPException(409) from None
        raise


def target_user(db: Database, user_id: UUID, *, lock: bool = False) -> User:
    user = lock_user(db, user_id) if lock else db.get(User, user_id)
    if user is None:
        raise HTTPException(404)
    return user


def guard_administrator(db: Database, user: User, actor: User) -> None:
    if user.id == actor.id:
        raise HTTPException(409)
    if user.role == UserRole.ADMINISTRATOR and user.is_active:
        count = db.scalar(
            select(func.count())
            .select_from(User)
            .where(User.role == UserRole.ADMINISTRATOR, User.is_active.is_(True))
        )
        if count == 1:
            raise HTTPException(409)


@router.get("")
def users(
    db: Database,
    _principal: Administrator,
    page: int = Query(1, ge=1, le=100000),
    page_size: int = Query(20, ge=1, le=100),
    search: str = Query("", max_length=160),
    role: UserRole | None = None,
    active: bool | None = None,
) -> UserPage:
    criteria = []
    if search.strip():
        query = search.strip().lower()
        criteria.append(
            or_(
                func.lower(User.username).contains(query, autoescape=True),
                func.lower(User.display_name).contains(query, autoescape=True),
            )
        )
    if role is not None:
        criteria.append(User.role == role)
    if active is not None:
        criteria.append(User.is_active == active)
    total = db.scalar(select(func.count()).select_from(User).where(*criteria)) or 0
    records = db.scalars(
        select(User)
        .where(*criteria)
        .order_by(func.lower(User.username), User.id)
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    return UserPage(
        items=[UserProfile.model_validate(user) for user in records],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/{user_id}")
def user_detail(user_id: UUID, db: Database, _principal: Administrator) -> UserProfile:
    return UserProfile.model_validate(target_user(db, user_id))


@router.post("", status_code=201, dependencies=csrf)
def create_user(
    payload: UserCreate,
    request: Request,
    db: Database,
    principal: Administrator,
) -> UserProfile:
    password = payload.password.get_secret_value()
    if not password_allowed(password):
        raise HTTPException(422)
    digest = hash_password(password)
    actor = administrative_actor(request, db, principal)
    try:
        user = add_user(db, payload, digest, temporary=True)
    except IntegrityError as error:
        if error.orig.sqlstate == "23505":
            raise HTTPException(409) from None
        raise
    event(request, db, "USER_CREATED", actor=actor.id, target_type="USER", target=user.id)
    profile = UserProfile.model_validate(user)
    commit_user(db)
    return profile


@router.patch("/{user_id}", dependencies=csrf)
def edit_user(
    user_id: UUID,
    payload: UserEdit,
    request: Request,
    db: Database,
    principal: Administrator,
) -> UserProfile:
    actor = administrative_actor(request, db, principal)
    user = target_user(db, user_id, lock=True)
    changes = payload.model_dump(exclude_unset=True)
    previous = user.role
    changing_role = "role" in changes and changes["role"] != previous
    if changing_role:
        guard_administrator(db, user, actor)
    for key, value in changes.items():
        setattr(user, key, value)
    if changing_role:
        invalidate_assignments(db, actor, user, UUID(request.state.request_id))
        revoke_sessions(db, user.id, "ROLE_CHANGED")
        event(
            request,
            db,
            "ROLE_CHANGED",
            actor=actor.id,
            target_type="USER",
            target=user.id,
            details={"previous_role": previous.value, "new_role": user.role.value},
        )
    event(request, db, "USER_UPDATED", actor=actor.id, target_type="USER", target=user.id)
    profile = UserProfile.model_validate(user)
    commit_user(db)
    return profile


def change_active(
    active: bool,
    user_id: UUID,
    request: Request,
    db: Database,
    principal: Administrator,
) -> UserProfile:
    actor = administrative_actor(request, db, principal)
    user = target_user(db, user_id, lock=True)
    if user.is_active != active:
        invalidate_assignments(db, actor, user, UUID(request.state.request_id))
        if not active:
            guard_administrator(db, user, actor)
            revoke_sessions(db, user.id, "ACCOUNT_INACTIVE")
        user.is_active = active
        name = "USER_ACTIVATED" if active else "USER_DEACTIVATED"
        event(request, db, name, actor=actor.id, target_type="USER", target=user.id)
    profile = UserProfile.model_validate(user)
    commit_user(db)
    return profile


@router.post("/{user_id}/activate", dependencies=csrf)
def activate(
    user_id: UUID,
    request: Request,
    db: Database,
    principal: Administrator,
) -> UserProfile:
    return change_active(True, user_id, request, db, principal)


@router.post("/{user_id}/deactivate", dependencies=csrf)
def deactivate(
    user_id: UUID,
    request: Request,
    db: Database,
    principal: Administrator,
) -> UserProfile:
    return change_active(False, user_id, request, db, principal)


@router.post("/{user_id}/reset-password", dependencies=csrf, status_code=204)
def reset_password(
    user_id: UUID,
    payload: PasswordReset,
    request: Request,
    db: Database,
    principal: Administrator,
) -> None:
    password = payload.password.get_secret_value()
    if not password_allowed(password):
        raise HTTPException(422)
    digest = hash_password(password)
    actor = administrative_actor(request, db, principal)
    user = target_user(db, user_id, lock=True)
    if user.id == actor.id:
        raise HTTPException(409)
    user.password_hash = digest
    user.password_changed_at = now_utc()
    user.must_change_password = True
    revoke_sessions(db, user.id, "PASSWORD_RESET")
    event(request, db, "PASSWORD_RESET", actor=actor.id, target_type="USER", target=user.id)
    db.commit()
