from concurrent.futures import ThreadPoolExecutor
from secrets import token_hex
from uuid import uuid4

import pytest
import test_authentication as auth_fixtures
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from test_authentication import ORIGIN, mutate, sign_in

from app.core.config import Settings, WorkerSettings
from app.db.session import build_engine
from app.main import create_app
from app.models.common import UserRole
from app.security.config import AuthSettings

account = auth_fixtures.account
database = auth_fixtures.database
pytestmark = pytest.mark.postgres


@pytest.fixture
def actors(account):
    settings = AuthSettings(signing_secret=token_hex(32), origin=ORIGIN)
    clients = []

    def open_actor(role=UserRole.INVESTIGATOR, *, temporary=False):
        uid, name = account(role, temporary=temporary)
        client = TestClient(create_app(Settings(), settings), base_url=ORIGIN)
        client.__enter__()
        clients.append(client)
        assert sign_in(client, name).status_code == 200
        return client, str(uid), name

    try:
        yield open_actor
    finally:
        for client in reversed(clients):
            client.__exit__(None, None, None)


def create(client, **changes):
    payload = dict(
        title=f"Synthetic case {uuid4().hex}",
        description="Private description",
        priority="HIGH",
        classification="RESTRICTED",
    )
    return mutate(client, "/cases", payload | changes)


def get(client, path):
    return client.get(f"/api/v1{path}")


def assign(admin, case_id, member):
    return mutate(admin, f"/cases/{case_id}/members", {"user_id": member})


def transition(client, case, status, reason=None):
    return mutate(
        client,
        f"/cases/{case['id']}/transitions",
        {
            "version": case["version"],
            "status": status,
            "reason": reason,
        },
    )


def test_create_scoped_listing_reviewer_denial_and_atomic_initial_assignment(actors):
    admin, _, _ = actors(UserRole.ADMINISTRATOR)
    inv, inv_id, _ = actors()
    reviewer, reviewer_id, _ = actors(UserRole.REVIEWER)
    outsider, _, _ = actors()

    assert create(reviewer).status_code == 403
    assert create(inv, lead_investigator_id=reviewer_id).status_code == 403
    failed_title = f"Atomic rollback {uuid4().hex}"
    assert create(admin, title=failed_title, lead_investigator_id=reviewer_id).status_code == 422
    assert get(admin, f"/cases?search={failed_title}").json()["total"] == 0

    created = create(inv)
    assert created.status_code == 201
    case = created.json()
    assert case["lead_investigator"]["id"] == inv_id
    assert case["description"] == "Private description"
    administrative = get(admin, f"/cases/{case['id']}").json()
    assert administrative["content_access"] is False and "description" not in administrative
    assert get(outsider, f"/cases/{case['id']}").status_code == 404
    assert get(outsider, "/dashboard/summary").json()["total"] == 0

    hidden = create(admin, title=f"Private title {uuid4().hex}")
    assert hidden.status_code == 201
    assert "description" not in hidden.json() and hidden.json()["lead_investigator"] is None
    assert get(inv, f"/cases?search={hidden.json()['title']}").json()["total"] == 0
    page = get(inv, "/cases?page_size=1").json()
    assert page["total"] == 1 and page["items"][0]["id"] == case["id"]
    assert page["items"][0].get("description") is None
    assert get(inv, "/dashboard/summary").json()["counts"]["OPEN"] == 1
    assert get(inv, "/cases?sort=description").status_code == 422
    assert get(reviewer, "/cases/eligible-members").status_code == 403


def test_case_patch_version_csrf_and_metadata_assignment_guards(actors):
    admin, _, _ = actors(UserRole.ADMINISTRATOR)
    inv, inv_id, _ = actors()
    reviewer, reviewer_id, _ = actors(UserRole.REVIEWER)
    case = create(admin, lead_investigator_id=inv_id).json()
    path = f"/cases/{case['id']}"
    assert inv.patch(f"/api/v1{path}", json={"title": "No CSRF", "version": 1}).status_code == 403
    assert assign(inv, case["id"], reviewer_id).status_code == 403
    assert assign(admin, case["id"], reviewer_id).status_code == 201
    assert assign(reviewer, case["id"], inv_id).status_code == 403
    assert assign(admin, case["id"], reviewer_id).status_code == 409
    version = get(inv, path).json()["version"]
    assert (
        mutate(
            admin,
            f"{path}/lead-investigator",
            {
                "version": version,
                "user_id": reviewer_id,
            },
            method="PUT",
        ).status_code
        == 422
    )
    assert (
        mutate(inv, path, {"version": version, "status": "CLOSED"}, method="PATCH").status_code
        == 422
    )
    assert (
        mutate(
            admin,
            path,
            {
                "version": version,
                "description": "Restricted field",
            },
            method="PATCH",
        ).status_code
        == 403
    )
    update = mutate(inv, path, {"version": version, "title": "Updated case"}, method="PATCH")
    assert update.status_code == 200
    assert (
        mutate(inv, path, {"version": version, "title": "Stale"}, method="PATCH").status_code == 409
    )
    assert get(inv, path).json()["title"] == "Updated case"


def test_membership_revocation_and_account_changes_preserve_history(actors):
    admin, _, _ = actors(UserRole.ADMINISTRATOR)
    inv, inv_id, name = actors()
    another, another_id, _ = actors()
    case = create(admin, lead_investigator_id=inv_id).json()
    path = f"/cases/{case['id']}"
    member = get(admin, f"{path}/members").json()["items"][0]
    cross_case = create(admin).json()
    assert (
        mutate(admin, f"/cases/{cross_case['id']}/members/{member['id']}/revoke").status_code == 404
    )
    assert mutate(admin, f"{path}/members/{member['id']}/revoke").status_code == 200
    assert get(inv, path).status_code == 404
    assert get(admin, path).json()["lead_investigator"] is None
    new = assign(admin, case["id"], inv_id).json()
    assert new["id"] != member["id"]
    current = get(admin, path).json()
    assert (
        mutate(
            admin,
            f"{path}/lead-investigator",
            {
                "version": current["version"],
                "user_id": inv_id,
            },
            method="PUT",
        ).status_code
        == 200
    )
    assert mutate(admin, f"/users/{inv_id}/deactivate").status_code == 200
    assert get(inv, path).status_code == 401
    assert get(admin, path).json()["lead_investigator"] is None
    assert assign(admin, case["id"], inv_id).status_code == 422
    assert mutate(admin, f"/users/{inv_id}/activate").status_code == 200
    assert sign_in(inv, name).status_code == 200
    assert get(inv, path).status_code == 404
    history = get(admin, f"{path}/members").json()
    assert history["total"] == 2 and all(row["revoked_at"] for row in history["items"])
    assert assign(admin, case["id"], another_id).status_code == 201
    assert get(another, path).status_code == 200
    assert (
        mutate(admin, f"/users/{another_id}", {"role": "REVIEWER"}, method="PATCH").status_code
        == 200
    )
    assert get(another, path).status_code == 401


def test_lifecycle_notes_revision_privacy_and_cross_case_identifiers(actors, database):
    admin, _, _ = actors(UserRole.ADMINISTRATOR)
    inv, inv_id, _ = actors()
    reviewer, reviewer_id, _ = actors(UserRole.REVIEWER)
    outsider, _, _ = actors()
    case = create(admin, lead_investigator_id=inv_id).json()
    path = f"/cases/{case['id']}"
    assert get(outsider, f"{path}/notes").status_code == 404
    assert mutate(outsider, f"{path}/notes", {"content": "Denied note"}).status_code == 404
    assert transition(admin, case, "UNDER_ANALYSIS").status_code == 403
    assert transition(inv, case, "CLOSED").status_code == 409
    case = transition(inv, case, "UNDER_ANALYSIS").json()
    assert transition(inv, case, "UNDER_REVIEW").status_code == 409
    assert assign(admin, case["id"], reviewer_id).status_code == 201
    case = get(inv, path).json()
    assert get(reviewer, path).json()["description"] == "Private description"
    old_body = "<script>plain text</script>"
    note = mutate(inv, f"{path}/notes", {"content": old_body}).json()
    note_path = f"{path}/notes/{note['id']}"
    assert get(admin, note_path).status_code == 404
    assert (
        mutate(reviewer, note_path, {"content": "Other", "revision": 1}, method="PATCH").status_code
        == 403
    )
    unrelated = create(inv).json()
    assert get(inv, f"/cases/{unrelated['id']}/notes/{note['id']}").status_code == 404
    revised = mutate(inv, note_path, {"content": "Second version", "revision": 1}, method="PATCH")
    assert revised.status_code == 200 and revised.json()["revision"] == 2
    assert (
        mutate(inv, note_path, {"content": "Stale", "revision": 1}, method="PATCH").status_code
        == 409
    )
    assert get(reviewer, f"{note_path}/revisions").json()["items"][0]["content"] == old_body

    case = transition(inv, case, "UNDER_REVIEW").json()
    assert transition(inv, case, "CLOSED", "Wrong role").status_code == 403
    assert transition(reviewer, case, "UNDER_ANALYSIS").status_code == 422
    case = transition(reviewer, case, "UNDER_ANALYSIS", "Private review reason").json()
    case = transition(inv, case, "UNDER_REVIEW").json()
    assert transition(reviewer, case, "CLOSED").status_code == 422
    case = transition(reviewer, case, "CLOSED", "Workflow approved").json()
    assert mutate(inv, f"{path}/notes", {"content": "Closed"}).status_code == 409
    assert (
        mutate(inv, note_path, {"content": "Closed", "revision": 2}, method="PATCH").status_code
        == 409
    )
    assert assign(admin, case["id"], inv_id).status_code == 409
    assert transition(admin, case, "UNDER_ANALYSIS").status_code == 422
    case = transition(admin, case, "UNDER_ANALYSIS", "Reopen for review").json()
    assert case["closed_at"] is None
    case = transition(inv, case, "UNDER_REVIEW").json()
    case = transition(reviewer, case, "CLOSED", "Workflow verified").json()
    assert transition(admin, case, "ARCHIVED").status_code == 422
    archived = transition(admin, case, "ARCHIVED", "Archive completed work").json()
    assert archived["status"] == "ARCHIVED" and archived["closed_at"] and archived["archived_at"]
    assert transition(admin, archived, "UNDER_ANALYSIS", "Terminal state").status_code == 409
    public = get(admin, f"{path}/activity").json()
    content = get(reviewer, f"{path}/activity").json()
    assert public["total"] + 2 == content["total"]
    assert all("reason" not in row for row in public["items"])
    assert any(row.get("reason") == "Private review reason" for row in content["items"])
    assert old_body not in str(content)

    with database[0].connect() as connection:
        details = (
            connection.execute(
                text("SELECT details FROM forensix.security_audit_events WHERE target_id=:case"),
                {"case": case["id"]},
            )
            .scalars()
            .all()
        )
        assert details and all(row == {} for row in details)


def test_case_activity_and_revisions_are_append_only_and_worker_cannot_read(database):
    worker = build_engine(WorkerSettings())
    try:
        for engine, statement in (
            (database[1], "UPDATE forensix.case_activity_events SET reason='edited'"),
            (database[1], "DELETE FROM forensix.case_note_revisions"),
            (worker, "SELECT * FROM forensix.case_activity_events"),
            (worker, "SELECT * FROM forensix.case_note_revisions"),
        ):
            with engine.connect() as connection, pytest.raises(DBAPIError) as error:
                connection.execute(text(statement))
            assert error.value.orig.sqlstate == "42501"
    finally:
        worker.dispose()


def test_concurrent_case_creation_assignment_and_transition(actors):
    first, uid, _ = actors()
    second, _, _ = actors()
    admin, _, _ = actors(UserRole.ADMINISTRATOR)
    other_admin, _, _ = actors(UserRole.ADMINISTRATOR)
    with ThreadPoolExecutor(max_workers=2) as pool:
        tasks = [pool.submit(create, client) for client in (first, second)]
        results = [task.result() for task in tasks]
        assert all(result.status_code == 201 for result in results)
        assert len({result.json()["case_number"] for result in results}) == 2

        case = create(admin).json()
        tasks = [pool.submit(assign, client, case["id"], uid) for client in (admin, other_admin)]
        assert sorted(task.result().status_code for task in tasks) == [201, 409]
        current = get(admin, f"/cases/{case['id']}").json()
        lead = mutate(
            admin,
            f"/cases/{case['id']}/lead-investigator",
            {
                "version": current["version"],
                "user_id": uid,
            },
            method="PUT",
        ).json()
        tasks = [pool.submit(transition, first, lead, "UNDER_ANALYSIS") for _ in range(2)]
        assert sorted(task.result().status_code for task in tasks) == [200, 409]


def test_missing_temporary_and_revoked_sessions_cannot_access_cases(actors):
    temporary, _, _ = actors(temporary=True)
    assert get(temporary, "/cases").status_code == 403
    client, _, _ = actors()
    assert get(client, "/cases").status_code == 200
    assert mutate(client, "/auth/logout-all").status_code == 204
    assert get(client, "/cases").status_code == 401
    assert get(client, "/dashboard/summary").status_code == 401
