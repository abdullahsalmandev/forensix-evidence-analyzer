import os
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import insert, select, text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session

from app.core.config import MigrationSettings, Settings, WorkerSettings
from app.db.session import build_engine
from app.main import create_app
from app.models import SecurityAuditEvent, User
from app.models.common import AuditOutcome, UserRole
from app.security.config import AuthSettings

pytestmark = pytest.mark.postgres

# Shape-only synthetic fixture value. No real password or token is used.
HASH = "$argon2id$v=19$m=65536,t=3,p=4$" + "A" * 22 + "$" + "B" * 43
INSERT_USER = text(
    """INSERT INTO forensix.users (username,email,display_name,password_hash,role)
       VALUES (:name,:email,:label,:digest,:role) RETURNING id"""
)


@pytest.fixture(scope="module")
def settings():
    target = os.getenv("FORENSIX_TEST_DATABASE")
    if not target:
        pytest.skip("Set FORENSIX_TEST_DATABASE to opt into isolated PostgreSQL tests")
    if not target.endswith("_test") or target != os.getenv("POSTGRES_DB"):
        pytest.fail("Integration tests require an explicitly selected disposable *_test database")
    return Settings(), WorkerSettings(), MigrationSettings()


@pytest.fixture(scope="module")
def engines(settings):
    values = tuple(build_engine(config) for config in settings)
    try:
        for engine in values:
            with engine.connect() as connection:
                assert (
                    connection.scalar(text("SELECT current_database()"))
                    == os.environ["FORENSIX_TEST_DATABASE"]
                )
        yield values
    finally:
        for engine in values:
            engine.dispose()


@pytest.fixture
def api(engines):
    with engines[0].connect() as connection, connection.begin() as transaction:
        yield connection
        transaction.rollback()


@pytest.fixture
def worker(engines):
    with engines[1].connect() as connection:
        yield connection


def insert_user(connection, **values):
    data = {
        "name": f"U_{uuid4().hex}",
        "email": f"{uuid4().hex}@example.test",
        "label": "Synthetic investigator",
        "digest": HASH,
        "role": "INVESTIGATOR",
    }
    return connection.execute(INSERT_USER, data | values).scalar_one()


def insert_case(connection, creator, **values):
    data = {
        "number": connection.scalar(text("SELECT nextval('forensix.case_number_seq')")),
        "user_id": creator,
        "title": "Synthetic investigation",
        "status": "OPEN",
        "priority": "MEDIUM",
        "classification": "INTERNAL",
    }
    return connection.execute(
        text(
            """INSERT INTO forensix.cases
               (case_number,title,created_by,status,priority,classification)
               VALUES ('FX-2000-' || lpad(CAST(:number AS text),
                    greatest(4,length(CAST(:number AS text))), '0'),
                    :title,:user_id,:status,:priority,:classification) RETURNING id"""
        ),
        data | values,
    ).scalar_one()


@contextmanager
def rejected(connection, state, exception=DBAPIError):
    # Expected failures use a savepoint so the remaining assertions can use the same connection.
    with pytest.raises(exception) as raised, connection.begin_nested():
        yield
    assert raised.value.orig.sqlstate == state


def test_runtime_settings_and_permissions(settings, engines):
    names = ("forensix_api", "forensix_worker", "forensix_migrator")
    for engine, name in zip(engines, names, strict=True):
        with engine.connect() as connection:
            row = connection.execute(
                text(
                    """SELECT current_user, rolsuper, rolcreatedb, rolcreaterole, rolbypassrls,
                              rolreplication, current_setting('TimeZone')
                       FROM pg_roles WHERE rolname = current_user"""
                )
            ).one()
            assert tuple(row) == (name, False, False, False, False, False, "UTC")
            assert connection.scalar(text("SHOW search_path")).replace(" ", "") == (
                "pg_catalog,forensix,pg_temp"
            )
    with TestClient(create_app(settings[0], AuthSettings(signing_secret="11" * 32))) as client:
        assert client.get("/api/v1/health/ready").json() == {"status": "ready"}
        with client.app.state.engine.connect() as connection:
            assert connection.scalar(text("SELECT current_user")) == "forensix_api"


def test_migrator_owns_schema_and_alembic_revision(engines):
    with engines[2].connect() as connection:
        assert (
            connection.scalar(text("SELECT version_num FROM forensix.alembic_version"))
            == "0007_digital_investigation"
        )
        owner = connection.scalar(
            text("SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'forensix'")
        )
        assert owner == "forensix_migrator"
        name = f"forensix.migration_probe_{uuid4().hex}"
        connection.execute(text(f"CREATE TABLE {name} (id integer)"))
        connection.rollback()
        assert connection.scalar(text("SELECT to_regclass(:name)"), {"name": name}) is None


@pytest.mark.parametrize(
    "command",
    [
        "CREATE ROLE forensix_permission_probe",
        "ALTER ROLE forensix_api SUPERUSER",
        "SET ROLE forensix_migrator",
        "CREATE SCHEMA forensix_permission_probe",
        "CREATE TABLE forensix.permission_probe (id integer)",
        "CREATE TABLE public.permission_probe (id integer)",
        "CREATE TEMP TABLE permission_probe (id integer)",
        "ALTER TABLE forensix.users ADD COLUMN permission_probe integer",
        "SELECT * FROM forensix.alembic_version",
        "DELETE FROM forensix.users",
    ],
)
def test_api_cannot_elevate_or_modify_schema(api, command):
    with rejected(api, "42501"):
        api.execute(text(command))


@pytest.mark.parametrize(
    "command",
    [
        "SELECT password_hash FROM forensix.users",
        "SELECT refresh_token_hash FROM forensix.auth_sessions",
        "UPDATE forensix.users SET role = 'ADMINISTRATOR'",
        "SELECT * FROM forensix.cases",
        "SELECT * FROM forensix.security_audit_events",
        "INSERT INTO forensix.security_audit_events (event_type,outcome) "
        "VALUES ('LOGIN_FAILED','FAILURE')",
        "UPDATE forensix.security_audit_events SET outcome = 'SUCCESS'",
        "DELETE FROM forensix.security_audit_events",
        "CREATE TABLE forensix.permission_probe (id integer)",
        "CREATE TEMP TABLE permission_probe (id integer)",
        "SET ROLE forensix_api",
    ],
)
def test_worker_cannot_access_domain_tables_or_elevate(worker, command):
    with rejected(worker, "42501"):
        worker.execute(text(command))


def test_public_grants_cannot_bypass_runtime_restrictions(engines):
    with engines[2].connect() as connection:
        for catalog, name, acl, owner, kind, condition in (
            ("pg_database", "datname", "datacl", "datdba", "d", "current_database()"),
            ("pg_namespace", "nspname", "nspacl", "nspowner", "n", "'forensix', 'public'"),
        ):
            assert not connection.scalar(
                text(
                    f"""SELECT EXISTS (
                         SELECT FROM {catalog}, LATERAL
                           aclexplode(coalesce({acl}, acldefault('{kind}', {owner}))) AS rights
                         WHERE {name} IN ({condition}) AND rights.grantee = 0)"""
                )
            )
        assert not connection.scalar(
            text(
                """SELECT EXISTS (
                   SELECT FROM pg_class AS c JOIN pg_namespace AS n ON n.oid = c.relnamespace,
                   LATERAL aclexplode(c.relacl) AS rights
                   WHERE n.nspname = 'forensix' AND rights.grantee = 0)"""
            )
        )


def test_api_domain_access_and_audit_is_insert_only(api):
    actor = insert_user(api)
    case_id = insert_case(api, actor)
    api.execute(
        text("INSERT INTO forensix.case_notes (case_id,author_id,content) VALUES (:c,:a,'Note')"),
        {"c": case_id, "a": actor},
    )
    assert api.scalar(text("SELECT title FROM forensix.cases WHERE id=:id"), {"id": case_id})
    assert api.scalar(text("SELECT password_hash FROM forensix.users WHERE id=:id"), {"id": actor})
    api.execute(
        insert(SecurityAuditEvent.__table__),
        {
            "actor_id": actor,
            "event_type": "AUTHORIZATION_DENIED",
            "outcome": AuditOutcome.DENIED,
            "details": {"reason_code": "ROLE_REQUIRED"},
        },
    )
    for command in (
        "SELECT * FROM forensix.security_audit_events",
        "UPDATE forensix.security_audit_events SET outcome = 'SUCCESS'",
        "DELETE FROM forensix.security_audit_events",
        "TRUNCATE forensix.security_audit_events",
    ):
        with rejected(api, "42501"):
            api.execute(text(command))
    for detail in ('{"password_hash":"synthetic"}', '{"reason_code":null}', '["synthetic"]'):
        with rejected(api, "23514", IntegrityError):
            api.execute(
                text(
                    """INSERT INTO forensix.security_audit_events (event_type,outcome,details)
                       VALUES ('LOGIN_FAILED','FAILURE',CAST(:details AS jsonb))"""
                ),
                {"details": detail},
            )


@pytest.mark.parametrize(
    ("field", "value", "state"),
    [
        ("name", "DifferentCase", "23505"),
        ("email", "EXAMPLE@example.test", "23505"),
        ("role", "OWNER", "23514"),
        ("label", None, "23502"),
        ("digest", "plaintext", "23514"),
    ],
)
def test_user_constraints(api, field, value, state):
    insert_user(api, name="differentcase", email="example@example.test")
    with rejected(api, state, IntegrityError):
        insert_user(api, **{field: value})


@pytest.mark.parametrize(
    ("field", "value", "state"),
    [
        ("status", "DELETED", "23514"),
        ("status", "CLOSED", "23514"),
        ("priority", "URGENT", "23514"),
        ("classification", "PUBLIC", "23514"),
        ("number", 123, "23505"),
        ("user_id", uuid4(), "23503"),
    ],
)
def test_case_constraints(api, field, value, state):
    actor = insert_user(api)
    insert_case(api, actor, number=123)
    with rejected(api, state, IntegrityError):
        insert_case(api, actor, **{field: value})


def test_membership_history_and_reassignment(api, engines):
    actor, member = insert_user(api), insert_user(api)
    case_id = insert_case(api, actor)
    args = {"case_id": case_id, "member": member, "actor": actor}
    assign = text(
        """INSERT INTO forensix.case_members (case_id,user_id,assigned_by)
           VALUES (:case_id,:member,:actor) RETURNING id"""
    )
    first = api.scalar(assign, args)
    with rejected(api, "23505", IntegrityError):
        api.scalar(assign, args)
    revoke = text(
        """UPDATE forensix.case_members SET revoked_at=now(),revoked_by=:actor WHERE id=:id"""
    )
    api.execute(revoke, {"actor": actor, "id": first})
    with rejected(api, "23514", IntegrityError):
        api.execute(revoke, {"actor": actor, "id": first})
    second = api.scalar(assign, args)
    assert second != first
    assert (
        api.scalar(text("SELECT count(*) FROM forensix.case_members WHERE case_id=:case_id"), args)
        == 2
    )

    # A separate owner transaction tests FK protection even for an identity allowed to delete.
    with engines[2].connect() as owner, owner.begin() as transaction:
        author = insert_user(owner)
        history = insert_case(owner, author)
        owner.execute(
            text(
                "INSERT INTO forensix.case_notes (case_id,author_id,content) VALUES (:c,:a,'Note')"
            ),
            {"c": history, "a": author},
        )
        for table, identifier in (("users", author), ("cases", history)):
            with rejected(owner, "23503", IntegrityError):
                owner.execute(
                    text(f"DELETE FROM forensix.{table} WHERE id=:id"), {"id": identifier}
                )
        transaction.rollback()


def test_session_expiration_and_digest_constraints(api):
    actor = insert_user(api)
    args = {"actor": actor, "digest": "c" * 64}
    with rejected(api, "23514", IntegrityError):
        api.execute(
            text(
                """INSERT INTO forensix.auth_sessions (user_id,refresh_token_hash,expires_at)
                   VALUES (:actor,:digest,now())"""
            ),
            args,
        )
    statement = text(
        """INSERT INTO forensix.auth_sessions (user_id,refresh_token_hash,expires_at)
           VALUES (:actor,:digest,now() + interval '1 day')"""
    )
    api.execute(statement, args)
    assert (
        api.scalar(
            text("SELECT refresh_token_hash FROM forensix.auth_sessions WHERE user_id = :actor"),
            args,
        )
        == args["digest"]
    )
    with rejected(api, "23505", IntegrityError):
        api.execute(statement, args)


def test_service_owned_transaction_rolls_back(engines):
    username = f"rollback_{uuid4().hex}"
    with Session(engines[0]) as session:
        with pytest.raises(IntegrityError), session.begin():
            session.add(
                User(
                    username=username,
                    email="rollback@example.test",
                    display_name="Rollback check",
                    password_hash=HASH,
                    role=UserRole.INVESTIGATOR,
                )
            )
            session.flush()
            assert session.scalar(select(User.role).where(User.username == username)) is (
                UserRole.INVESTIGATOR
            )
            insert_user(session, name=username)
        assert session.scalar(select(User).where(User.username == username)) is None


def test_sequence_allocations_are_safe_across_connections(engines):
    def allocate(_index):
        with engines[0].connect() as connection:
            return connection.scalar(text("SELECT nextval('forensix.case_number_seq')"))

    with ThreadPoolExecutor(max_workers=4) as executor:
        values = list(executor.map(allocate, range(12)))
    assert len(set(values)) == 12
