import os
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from secrets import token_hex
from uuid import uuid4

import jwt
import pytest
from argon2 import PasswordHasher
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.config import MigrationSettings, Settings, WorkerSettings
from app.db.session import build_engine
from app.main import create_app
from app.models import AuthSession, SecurityAuditEvent, User
from app.models.common import UserRole
from app.schemas.auth import UserCreate
from app.security.browser import ACCESS, CSRF, REFRESH
from app.security.config import AuthSettings
from app.security.init_admin import initialize
from app.security.passwords import hash_password, needs_rehash, password_allowed, verify_password
from app.security.tokens import access_token, decode_access, token_digest
from app.services.users import add_user

ORIGIN = "http://127.0.0.1:3000"
PASSWORD = "Synthetic café password only for tests"
NEXT = "A different synthetic password only for tests"


def test_argon2_salts_unicode_and_policy():
    one, two = hash_password(PASSWORD), hash_password(PASSWORD)
    assert one.startswith("$argon2id$v=19$m=65536,t=3,p=2$")
    assert one != two and PASSWORD not in one
    assert verify_password(PASSWORD, one) and not verify_password(NEXT, one)
    assert not needs_rehash(one)
    assert password_allowed("é " * 64)
    assert not password_allowed("short")
    assert not password_allowed("password12345678")
    assert not password_allowed("é " * 129)


@pytest.mark.parametrize(
    "variant", ["expired", "signature", "issuer", "audience", "alg", "missing"]
)
def test_jwt_rejects_invalid_claims(variant):
    settings = AuthSettings(signing_secret=token_hex(32), origin=ORIGIN)
    user, session = uuid4(), uuid4()
    valid = access_token(settings, user, session, datetime.now(UTC) + timedelta(minutes=5))
    assert decode_access(settings, valid) == (user, session)
    claims = jwt.decode(valid, options={"verify_signature": False})
    key = settings.key
    algorithm = "HS256"
    if variant == "expired":
        claims["iat"] -= 1000
        claims["exp"] -= 1000
    elif variant == "signature":
        key = bytes.fromhex(token_hex(32))
    elif variant == "issuer":
        claims["iss"] = "different-issuer"
    elif variant == "audience":
        claims["aud"] = "different-audience"
    elif variant == "alg":
        algorithm = "HS384"
        key = bytes.fromhex(token_hex(48))
    else:
        claims.pop("jti")
    assert decode_access(settings, jwt.encode(claims, key, algorithm=algorithm)) is None


@pytest.fixture(scope="module")
def database():
    target = os.getenv("FORENSIX_TEST_DATABASE")
    if not target:
        pytest.skip("Requires an isolated PostgreSQL test database")
    if not target.endswith("_test") or target != os.getenv("POSTGRES_DB"):
        pytest.fail("Use an explicitly selected disposable *_test database")
    owner = build_engine(MigrationSettings())
    runtime = build_engine(Settings())
    try:
        with owner.connect() as connection:
            assert connection.scalar(text("SELECT current_database()")) == target
        yield owner, runtime
    finally:
        owner.dispose()
        runtime.dispose()


@pytest.fixture
def account(database):
    _, runtime = database

    def create(role=UserRole.INVESTIGATOR, *, temporary=False, legacy=False):
        name = f"test_{uuid4().hex}"
        payload = UserCreate(
            username=name,
            display_name="Synthetic investigator",
            email=f"{name}@example.test",
            role=role,
            password=PASSWORD,
        )
        digest = (
            PasswordHasher(time_cost=2, memory_cost=32768, parallelism=2).hash(PASSWORD)
            if legacy
            else hash_password(PASSWORD)
        )
        with Session(runtime) as db, db.begin():
            user = add_user(db, payload, digest, temporary=temporary)
            return user.id, name

    return create


@pytest.fixture
def client(database):
    settings = AuthSettings(signing_secret=token_hex(32), origin=ORIGIN)
    with TestClient(create_app(Settings(), settings), base_url=ORIGIN) as test_client:
        yield test_client


def mutate(client, path, data=None, *, method="POST"):
    csrf = client.get("/api/v1/auth/csrf").json()["token"]
    origin = str(client.base_url).rstrip("/")
    options = {"json": data} if data is not None else {}
    return client.request(
        method, "/api/v1" + path, headers={"Origin": origin, "X-CSRF-Token": csrf}, **options
    )


def sign_in(client, username, password=PASSWORD):
    return mutate(client, "/auth/login", {"username": username, "password": password})


def header(client, token=None):
    values = {cookie.name: cookie.value for cookie in client.cookies.jar}
    if token is not None:
        values[REFRESH] = token
    return "; ".join(f"{name}={value}" for name, value in values.items())


@pytest.mark.postgres
def test_login_csrf_cookie_flags_rehash_and_logout(client, account, database):
    uid, name = account(legacy=True)
    path = "/api/v1/auth/login"
    payload = {"username": name, "password": PASSWORD}
    assert client.get("/api/v1/auth/me").status_code == 401
    assert client.post(path, json=payload).status_code == 403
    csrf = client.get("/api/v1/auth/csrf").json()["token"]
    assert (
        client.post(
            path,
            json=payload,
            headers={
                "Origin": "https://untrusted.example",
                "X-CSRF-Token": csrf,
            },
        ).status_code
        == 403
    )
    assert (
        client.post(
            path,
            json=payload,
            headers={
                "Origin": ORIGIN,
                "X-CSRF-Token": "invalid",
            },
        ).status_code
        == 403
    )
    response = sign_in(client, name.upper())
    assert response.status_code == 200
    assert response.json()["id"] == str(uid)
    assert set(response.json()) == {
        "id",
        "username",
        "display_name",
        "email",
        "role",
        "is_active",
        "must_change_password",
    }
    response_cookies = response.headers.get_list("set-cookie")
    assert len(response_cookies) == 2
    assert all(
        "HttpOnly" in item and "SameSite=strict" in item and "Secure" not in item
        for item in response_cookies
    )
    assert any("Path=/api/v1/auth" in item for item in response_cookies)
    access = client.cookies.get(ACCESS)
    refresh = client.cookies.get(REFRESH)
    assert access not in response.text and refresh not in response.text
    with Session(database[0]) as db:
        assert not needs_rehash(db.get(User, uid).password_hash)
        session = db.scalar(select(AuthSession).where(AuthSession.user_id == uid))
        assert session.refresh_token_hash == token_digest(refresh)
        assert session.refresh_token_hash != refresh
    assert client.get("/api/v1/auth/me").status_code == 200
    response = mutate(client, "/auth/logout")
    assert response.status_code == 204
    assert all("Max-Age=0" in item for item in response.headers.get_list("set-cookie"))
    assert (
        client.get("/api/v1/auth/me", headers={"Cookie": f"{ACCESS}={access}"}).status_code == 401
    )
    assert any(cookie.name == CSRF for cookie in client.cookies.jar)


@pytest.mark.postgres
def test_rotation_and_parallel_reuse_revoke_session_family(client, account):
    _, name = account()
    assert sign_in(client, name).status_code == 200
    first = client.cookies.get(REFRESH)
    expires = client.get("/api/v1/auth/sessions").json()[0]["expires_at"]
    assert mutate(client, "/auth/refresh").status_code == 200
    second = client.cookies.get(REFRESH)
    assert second != first
    assert client.get("/api/v1/auth/sessions").json()[0]["expires_at"] == expires

    token = client.get("/api/v1/auth/csrf").json()["token"]
    headers = {"Cookie": header(client), "Origin": ORIGIN, "X-CSRF-Token": token}
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [
            pool.submit(client.post, "/api/v1/auth/refresh", headers=headers) for _ in range(2)
        ]
        results = [future.result() for future in futures]
    assert sorted(response.status_code for response in results) == [200, 401]
    assert client.get("/api/v1/auth/me").status_code == 401

    # A digest from the first rotation is rejected even after additional rotations.
    replay = client.post(
        "/api/v1/auth/refresh", headers=headers | {"Cookie": header(client, first)}
    )
    assert replay.status_code == 401


@pytest.mark.postgres
def test_session_ownership_password_change_expiry_and_log_out_all(client, account, database):
    first, name = account()
    _, another = account()
    assert sign_in(client, another).status_code == 200
    other_session = client.get("/api/v1/auth/sessions").json()[0]["id"]
    assert sign_in(client, name).status_code == 200
    assert mutate(client, f"/auth/sessions/{other_session}", method="DELETE").status_code == 404
    assert (
        mutate(
            client, "/auth/change-password", {"current_password": NEXT, "new_password": PASSWORD}
        ).status_code
        == 401
    )
    assert (
        mutate(
            client, "/auth/change-password", {"current_password": PASSWORD, "new_password": NEXT}
        ).status_code
        == 204
    )
    assert sign_in(client, name, NEXT).status_code == 200
    with Session(database[0]) as db, db.begin():
        db.execute(
            text("""UPDATE forensix.auth_sessions SET
            created_at=now() - interval '2 days', expires_at=now() - interval '1 day',
            last_used_at=NULL WHERE user_id=:uid AND revoked_at IS NULL"""),
            {"uid": first},
        )
    assert mutate(client, "/auth/refresh").status_code == 401
    assert client.get("/api/v1/auth/me").status_code == 401
    assert sign_in(client, name, NEXT).status_code == 200
    assert mutate(client, "/auth/logout-all").status_code == 204
    assert mutate(client, "/auth/refresh").status_code == 401


@pytest.mark.postgres
@pytest.mark.parametrize("role", [UserRole.INVESTIGATOR, UserRole.REVIEWER])
def test_non_admin_is_denied_and_denial_is_audited(client, account, database, role):
    uid, name = account(role)
    assert sign_in(client, name).status_code == 200
    denial = client.get("/api/v1/users")
    assert denial.status_code == 403
    with Session(database[0]) as db:
        row = db.scalar(
            select(SecurityAuditEvent).where(
                SecurityAuditEvent.actor_id == uid,
                SecurityAuditEvent.event_type == "AUTHORIZATION_DENIED",
            )
        )
        assert str(row.request_id) == denial.headers["X-Request-ID"]
        assert row.details == {"reason_code": "ROLE_REQUIRED"}


@pytest.mark.postgres
def test_administration_and_temporary_password_workflow(client, account):
    admin, name = account(UserRole.ADMINISTRATOR)
    assert sign_in(client, name).status_code == 200
    assert mutate(client, f"/users/{admin}/deactivate").status_code == 409
    assert (
        mutate(client, f"/users/{admin}", {"role": "REVIEWER"}, method="PATCH").status_code == 409
    )
    name2 = f"created_{uuid4().hex}"
    data = {
        "username": name2,
        "display_name": "Temporary account",
        "email": f"{name2}@example.test",
        "role": "REVIEWER",
        "password": PASSWORD,
    }
    assert mutate(client, "/users", data | {"is_active": False}).status_code == 422
    created = mutate(client, "/users", data)
    assert created.status_code == 201
    uid = created.json()["id"]
    assert mutate(client, "/users", data).status_code == 409
    assert (
        client.get(f"/api/v1/users?role=REVIEWER&active=true&search={name2}").json()["total"] == 1
    )
    assert (
        mutate(client, f"/users/{uid}", {"role": "INVESTIGATOR"}, method="PATCH").status_code == 200
    )
    admin_cookies = header(client)
    assert sign_in(client, name2).json()["must_change_password"] is True
    assert client.get("/api/v1/auth/sessions").status_code == 403
    assert client.get("/api/v1/users").status_code == 403
    changed = mutate(
        client, "/auth/change-password", {"current_password": PASSWORD, "new_password": NEXT}
    )
    assert changed.status_code == 204
    assert sign_in(client, name2, NEXT).json()["must_change_password"] is False
    assert client.get("/api/v1/auth/me").json()["role"] == "INVESTIGATOR"

    def admin_post(path, data=None):
        csrf = client.get("/api/v1/auth/csrf").json()["token"]
        return client.post(
            f"/api/v1/users/{uid}{path}",
            json=data,
            headers={
                "Origin": ORIGIN,
                "X-CSRF-Token": csrf,
                "Cookie": admin_cookies,
            },
        )

    assert admin_post("/reset-password", {"password": PASSWORD}).status_code == 204
    assert client.get("/api/v1/auth/me").status_code == 401
    assert sign_in(client, name2).json()["must_change_password"] is True
    assert admin_post("/deactivate").status_code == 200
    assert client.get("/api/v1/auth/me").status_code == 401
    assert sign_in(client, name2).status_code == 401
    assert admin_post("/activate").status_code == 200
    assert sign_in(client, name2).status_code == 200


@pytest.mark.postgres
def test_login_throttling_persists_and_audits_without_credentials(account, database):
    _, name = account()
    auth = AuthSettings(signing_secret=token_hex(32), origin=ORIGIN, account_limit=2)
    app = create_app(Settings(), auth)
    with TestClient(app, base_url=ORIGIN) as first:
        failure = sign_in(first, name, NEXT)
        unknown = sign_in(first, f"missing_{uuid4().hex}", NEXT)
        assert failure.status_code == unknown.status_code == 401
        assert failure.json()["error"]["message"] == unknown.json()["error"]["message"]
        assert sign_in(first, name, NEXT).status_code == 401
    with TestClient(app, base_url=ORIGIN) as restarted:
        limited = sign_in(restarted, name)
        assert limited.status_code == 429 and int(limited.headers["Retry-After"]) > 0
        with Session(database[0]) as db, db.begin():
            for response, event in ((failure, "LOGIN_FAILED"), (limited, "LOGIN_THROTTLED")):
                row = db.scalar(
                    select(SecurityAuditEvent).where(
                        SecurityAuditEvent.request_id == response.headers["X-Request-ID"],
                        SecurityAuditEvent.event_type == event,
                    )
                )
                assert row is not None and PASSWORD not in str(row.details)
            db.execute(
                text("UPDATE forensix.login_throttle SET window_started_at = now() - interval '1h'")
            )
        assert sign_in(restarted, name).status_code == 200


@pytest.mark.postgres
def test_ssl_mode_requires_secure_host_cookies(account, database):
    _, name = account()
    settings = AuthSettings(signing_secret=token_hex(32), origin="https://workbench.example")
    with TestClient(create_app(Settings(), settings), base_url=settings.origin) as client:
        response = sign_in(client, name)
        assert response.status_code == 200
        assert all(
            item.startswith("__Host-") and "Secure" in item and "Path=/;" in item
            for item in response.headers.get_list("set-cookie")
        )
        assert client.get("/api/v1/auth/me").status_code == 200
    worker = build_engine(WorkerSettings())
    try:
        with worker.connect() as connection:
            for table in ("refresh_history", "login_throttle"):
                with pytest.raises(DBAPIError) as error, connection.begin_nested():
                    connection.execute(text(f"SELECT * FROM forensix.{table}"))
                assert error.value.orig.sqlstate == "42501"
    finally:
        worker.dispose()


@pytest.mark.postgres
def test_first_admin_refuses_reinitializing_existing_users(database, account):
    account(UserRole.ADMINISTRATOR)
    _, runtime = database
    with Session(runtime) as db:
        assert not initialize(
            db,
            UserCreate(
                username="duplicate_admin",
                email="duplicate_admin@example.test",
                display_name="Unsafe repeat",
                role=UserRole.ADMINISTRATOR,
                password=PASSWORD,
            ),
        )


@pytest.mark.postgres
def test_concurrent_admin_deactivation_cannot_invalidate_both_actors(account, database):
    left, left_name = account(UserRole.ADMINISTRATOR)
    right, right_name = account(UserRole.ADMINISTRATOR)
    settings = AuthSettings(signing_secret=token_hex(32), origin=ORIGIN)
    with (
        TestClient(create_app(Settings(), settings), base_url=ORIGIN) as one,
        TestClient(create_app(Settings(), settings), base_url=ORIGIN) as two,
        ThreadPoolExecutor(max_workers=2) as pool,
    ):
        assert sign_in(one, left_name).status_code == 200
        assert sign_in(two, right_name).status_code == 200
        results = [
            pool.submit(mutate, one, f"/users/{right}/deactivate"),
            pool.submit(mutate, two, f"/users/{left}/deactivate"),
        ]
        assert sorted(future.result().status_code for future in results) == [200, 401]
    with Session(database[0]) as db:
        records = db.scalars(select(User).where(User.id.in_([left, right]))).all()
        assert sum(user.is_active for user in records) == 1


@pytest.mark.postgres
def test_logout_revokes_current_access_even_if_refresh_cookie_is_missing(client, account):
    _, name = account()
    assert sign_in(client, name).status_code == 200
    access = client.cookies.get(ACCESS)
    client.cookies.delete(REFRESH)
    assert mutate(client, "/auth/logout").status_code == 204
    response = client.get("/api/v1/auth/me", headers={"Cookie": f"{ACCESS}={access}"})
    assert response.status_code == 401
