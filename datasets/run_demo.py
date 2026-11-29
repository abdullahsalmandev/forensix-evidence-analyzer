"""Run the synthetic Operation Silent Transfer workflow against an isolated local ForensiX."""

import argparse
import getpass
import json
import os
import secrets
import time
from datetime import UTC, datetime
from hashlib import sha256
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import (
    HTTPCookieProcessor,
    HTTPRedirectHandler,
    Request,
    build_opener,
)

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Client:
    def __init__(self, origin: str):
        self.origin = origin
        self.opener = build_opener(HTTPCookieProcessor(CookieJar()), NoRedirect())

    def request(self, path, body=None, *, post=False, expected=200, manifest=None):
        headers = {}
        if post:
            headers = {
                "Origin": self.origin,
                "X-CSRF-Token": self.request("/auth/csrf")["token"],
                "Content-Type": "application/json",
            }
        if manifest is not None:
            headers["Content-Type"] = "application/octet-stream"
            headers["X-Evidence-Manifest"] = json.dumps(manifest)
        elif body is not None:
            body = json.dumps(body).encode()
        request = Request(
            self.origin + "/api/v1" + path,
            headers=headers,
            data=body,
            method="POST" if post else "GET",
        )
        try:
            response = self.opener.open(request, timeout=90)
        except HTTPError as error:
            response = error
        with response as stream:
            if stream.status != expected:
                raise RuntimeError(
                    f"{request.method} {path} returned {stream.status}, expected {expected}"
                )
            data = stream.read()
            if data and stream.headers.get_content_type() == "application/json":
                return json.loads(data)
            return data

    def post(self, path, body=None, expected=200):
        return self.request(path, body, post=True, expected=expected)

    def login(self, username, password):
        return self.post("/auth/login", {"username": username, "password": password})


def provision(admin, role, suffix):
    username = f"silent_{role.lower()}_{suffix}"
    temporary, password = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    account = admin.post(
        "/users",
        {
            "username": username,
            "display_name": f"Demo {role.title()}",
            "email": f"{username}@example.test",
            "role": role,
            "password": temporary,
        },
        201,
    )
    client = Client(admin.origin)
    client.login(username, temporary)
    client.post(
        "/auth/change-password",
        {"current_password": temporary, "new_password": password},
        204,
    )
    client.login(username, password)
    return client, account["id"]


def complete(client, base, job, allowed=("COMPLETED",)):
    route = f"{base}/analysis/jobs/{job['id']}"
    deadline = time.monotonic() + 110
    while time.monotonic() < deadline:
        current = client.request(route)
        if current["state"] not in ("QUEUED", "RUNNING"):
            if current["state"] not in allowed:
                raise RuntimeError(
                    f"{current['kind']} ended {current['state']} ({current['error']})"
                )
            print(f"{current['kind']} {current['state']}", flush=True)
            return current
        time.sleep(0.5)
    raise TimeoutError("Analysis job did not finish within its demonstration window")


def verify_checkpoint(bundle, pinned_key):
    row = bundle["checkpoint"]
    if sha256(bytes.fromhex(pinned_key)).hexdigest() != row["key_id"]:
        raise ValueError(
            "Checkpoint key identifier differs from the separately pinned key"
        )
    instant = datetime.fromisoformat(row["occurred_at"]).astimezone(UTC)
    payload = [
        "forensix.custody.checkpoint",
        row["version"],
        row["case_id"],
        row["sequence"],
        row["head_hash"],
        instant.isoformat(timespec="microseconds").replace("+00:00", "Z"),
        row["key_id"],
    ]
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(pinned_key)).verify(
        bytes.fromhex(row["signature"]),
        json.dumps(payload, separators=(",", ":")).encode(),
    )


def upload(client, base, path, baseline):
    manifest = {
        "name": path.name,
        "kind": "RAW",
        "source": "Fictional exercise",
        "description": "Operation Silent Transfer ground truth",
        "files": [{"path": path.name, "size": baseline["bytes"]}],
    }
    response = client.request(
        f"{base}/evidence",
        path.read_bytes(),
        post=True,
        expected=201,
        manifest=manifest,
    )
    for digest in ("md5", "sha256"):
        assert response[digest] == baseline[digest]
    assert (
        client.post(f"{base}/evidence/{response['id']}/verify")["result"] == "VERIFIED"
    )
    return response["id"]


def examination(client, base, evidence, index, kind, **options):
    job = client.post(
        f"{base}/examination/evidence/{evidence}",
        {"kind": kind, "index_id": index} | options,
        202,
    )
    complete(client, base, job, ("COMPLETED", "PARTIAL"))
    route = f"{base}/examination/jobs/{job['id']}/results"
    return route, client.request(route + "?page_size=100")["items"]


def inspect_sources(investigator, base, evidence, index, truth):
    root = f"{base}/investigation"
    artifact = investigator.post(
        f"{root}/evidence/{evidence}/artifacts",
        {
            "index_id": index,
            "categories": ["BROWSER", "EXIF"],
        },
        202,
    )
    complete(investigator, base, artifact, ("COMPLETED", "PARTIAL"))
    artifacts = investigator.request(f"{root}/records?job_id={artifact['id']}")["items"]
    visits = [row for row in artifacts if row["subtype"] == "BROWSER_VISIT"]
    actual = {
        row["values"]["url"]: datetime.fromisoformat(row["occurred_at"])
        for row in visits
    }
    assert actual == {
        url: datetime.fromisoformat(stamp) for url, stamp in truth["browser_visits"]
    }
    assert any(
        truth["exif"]["make"] in json.dumps(row["values"])
        for row in artifacts
        if row["category"] == "EXIF"
    )
    timeline = investigator.post(
        f"{root}/timeline", {"category": "BROWSER", "order": "asc"}
    )["items"]
    assert [row["category"] for row in timeline] == ["BROWSER", "BROWSER"]
    for mode, query in (("KEYWORD", truth["keyword"]), ("REGEX", truth["regex"])):
        job = investigator.post(
            f"{root}/evidence/{evidence}/search",
            {
                "index_id": index,
                "mode": mode,
                "query": query,
            },
            202,
        )
        complete(investigator, base, job, ("COMPLETED", "PARTIAL"))
        rows = investigator.request(f"{root}/records?job_id={job['id']}")["items"]
        assert any(
            row["values"].get("match") in (truth["keyword"], "SYNTH-0042")
            for row in rows
        )
    return visits[0], timeline[0]


def change_case(client, base, status, reason=None):
    version = client.request(base)["version"]
    client.post(
        f"{base}/transitions", {"status": status, "version": version, "reason": reason}
    )


def exercise(admin, fixtures, output):
    truth = json.loads((fixtures / "ground-truth.json").read_text())
    suffix = secrets.token_hex(4)
    investigator, _ = provision(admin, "INVESTIGATOR", suffix)
    reviewer, reviewer_id = provision(admin, "REVIEWER", suffix)
    case = investigator.post(
        "/cases",
        {
            "title": truth["scenario"],
            "classification": "INTERNAL",
            "priority": "MEDIUM",
            "description": "Fictional verification and reporting exercise",
        },
        201,
    )
    base = f"/cases/{case['id']}"
    print(f"Case {case['case_number']} ({case['id']})", flush=True)
    reviewer.request(f"{base}/evidence", expected=404)
    investigator.request("/users", expected=403)
    admin.post(f"{base}/members", {"user_id": reviewer_id}, 201)
    change_case(investigator, base, "UNDER_ANALYSIS")
    detection = {}
    for kind, name, layout in (
        ("KNOWN_BAD", "known-test-hash.txt", "TEXT"),
        ("YARA", "silent-transfer.yar", "YARA"),
    ):
        record = admin.post(
            "/detection-sets",
            {
                "kind": kind,
                "name": f"Silent Transfer {kind} {suffix}",
                "version": "1",
                "source": "Harmless synthetic indicator",
                "layout": layout,
                "content": (fixtures / name).read_text(),
            },
            201,
        )
        detection[kind] = record["id"]

    path = fixtures / "silent-transfer-gpt.raw"
    evidence = upload(investigator, base, path, truth["images"][path.name])
    index = investigator.post(f"{base}/analysis/evidence/{evidence}", {}, 202)
    complete(investigator, base, index)
    volume = investigator.request(f"{base}/analysis/jobs/{index['id']}/volumes")[0]
    assert (
        volume["offset"] == truth["gpt_partition_offset"]
        and volume["filesystem"] == "FAT32"
    )
    files = investigator.request(
        f"{base}/analysis/jobs/{index['id']}/volumes/{volume['id']}/files?page_size=100"
    )["items"]
    assert set(truth["allocated"]) <= {
        row["name"] for row in files if row["allocation"] == "ALLOCATED"
    }
    candidates = investigator.request(
        f"{base}/examination/evidence/{evidence}/deleted?index_id={index['id']}"
    )["items"]
    deleted = next(
        row for row in candidates if row["name"].lower().endswith("emoved.txt")
    )
    for kind, fixture, options, expected in (
        ("RECOVERY", truth["deleted"], {"file_ids": [deleted["id"]]}, "RECOVERED"),
        (
            "CARVING",
            truth["carving"]["fixture"],
            {"formats": ["PNG"]},
            "STRUCTURE_VALIDATED",
        ),
        ("SIGNATURE_SCAN", truth["signature"]["fixture"], {}, "MISMATCH"),
        (
            "HASH_SCAN",
            truth["known_hash"],
            {"set_ids": [detection["KNOWN_BAD"]]},
            "KNOWN_BAD",
        ),
        ("YARA_SCAN", truth["known_hash"], {"set_ids": [detection["YARA"]]}, "MATCH"),
    ):
        route, results = examination(
            investigator, base, evidence, index["id"], kind, **options
        )
        result = next(
            row
            for row in results
            if row["status"] == expected
            and (
                row["name"].lower() == fixture.lower()
                or kind == "CARVING"
                or kind == "RECOVERY"
                and row["name"].lower().endswith("emoved.txt")
            )
        )
        if kind == "CARVING":
            assert (
                result["details"]["offset"]
                == truth["carving"]["offset"] + truth["gpt_partition_offset"]
            )
        if kind in ("RECOVERY", "CARVING"):
            data = investigator.post(f"{route}/{result['id']}/export")
            assert sha256(data).hexdigest() == truth["fixtures"][fixture]["sha256"]
            (output / fixture).write_bytes(data)
        if kind == "SIGNATURE_SCAN":
            mismatch = result
    artifact, event = inspect_sources(investigator, base, evidence, index["id"], truth)
    finding = investigator.post(
        f"{base}/findings",
        {
            "title": "Synthetic PNG with a text extension",
            "observation": "MOVED.TXT contains PNG bytes. The original fixture matches the known ground truth.",
            "interpretation": "This supports a file naming discrepancy in the fictional scenario.",
            "severity": "MEDIUM",
            "references": [
                {"source": "EXAMINATION", "id": mismatch["id"]},
                {"source": "ARTIFACT", "id": artifact["id"]},
                {
                    "source": "TIMELINE",
                    "id": event["source_id"],
                    "event_type": event["event_type"],
                },
            ],
        },
        201,
    )
    review = f"{base}/findings/{finding['id']}/review"
    investigator.post(review, {"action": "SUBMIT", "revision": 1})
    assert (
        reviewer.post(
            review,
            {
                "action": "CONFIRM",
                "revision": 2,
                "comment": "Checked the retained provenance and fixture bytes.",
            },
        )["status"]
        == "CONFIRMED"
    )
    change_case(investigator, base, "UNDER_REVIEW")
    assert investigator.post(f"{base}/custody/verify")["status"] == "STRUCTURALLY_VALID"
    checkpoint = investigator.post(f"{base}/custody/checkpoints", expected=201)
    bundle = investigator.request(
        f"{base}/custody/checkpoints/{checkpoint['id']}/export"
    )
    (output / "checkpoint.json").write_text(json.dumps(bundle, indent=2) + "\n")
    (output / "trusted-public-key.txt").write_text(bundle["public_key"] + "\n")
    verify_checkpoint(bundle, bundle["public_key"])
    report = investigator.post(
        f"{base}/reports",
        {
            "title": truth["scenario"],
            "scope": "Synthetic GPT FAT32 image and linked observations.",
            "executive_summary": "Validated recovery, carving, classifications, artifacts and timeline against the exercise manifest.",
            "conclusion": "The results document a synthetic fixture. No real activity is attributed.",
            "mode": "FINAL",
            "finding_ids": [finding["id"]],
            "evidence_ids": [evidence],
            "sections": [
                "FILESYSTEM_INDEX",
                "RECOVERY",
                "CARVING",
                "SIGNATURE_SCAN",
                "HASH_SCAN",
                "YARA_SCAN",
                "ARTIFACT_EXTRACT",
                "CONTENT_SEARCH",
                "TIMELINE",
            ],
        },
        202,
    )
    complete(investigator, base, {"id": report["job_id"]})
    report_route = f"{base}/reports/{report['id']}"
    final = reviewer.request(report_route)
    assert final["verified"] and final["status"] == "FINALIZED"
    assert all(reviewer.request(f"{report_route}/verify").values())
    admin.request(f"{report_route}/download/html", post=True, expected=404)
    for kind in ("html", "pdf"):
        data = reviewer.post(f"{report_route}/download/{kind}")
        assert sha256(data).hexdigest() == final[f"{kind}_sha256"]
        (output / f"silent-transfer.{kind}").write_bytes(data)
    change_case(reviewer, base, "CLOSED", "Synthetic examination and review complete")
    assert investigator.request(base)["status"] == "CLOSED"
    (output / "case.json").write_text(
        json.dumps({"id": case["id"], "report": final}, indent=2) + "\n"
    )
    print("Verified exports and closed the case.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixtures", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--origin", default="http://127.0.0.1:3000")
    parser.add_argument("--admin", required=True)
    args = parser.parse_args()
    address = urlsplit(args.origin)
    if (
        address.hostname not in ("127.0.0.1", "localhost", "::1")
        or address.path
        or address.username
        or address.query
        or address.fragment
    ):
        parser.error("Use a loopback origin for the disposable demonstration")
    args.output.mkdir(mode=0o700)
    client = Client(args.origin)
    client.login(
        args.admin,
        os.environ.get("FORENSIX_DEMO_ADMIN_PASSWORD")
        or getpass.getpass("Administrator password: "),
    )
    exercise(client, args.fixtures, args.output)
