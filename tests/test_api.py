import os
import sys

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from datetime import datetime, timedelta

os.environ.setdefault("SECRET_KEY", "test-only-secret-key-that-is-long-enough-for-ci")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))

from database import Base, get_db  # noqa: E402
import models  # noqa: E402
from main import app  # noqa: E402
from sharing import hash_share_token  # noqa: E402

TEST_DB_URL = "sqlite:///./test_vulntracker.db"
engine = create_engine(TEST_DB_URL, connect_args={"check_same_thread": False})
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


app.dependency_overrides[get_db] = override_get_db
client = TestClient(app, raise_server_exceptions=False)


@pytest.fixture(autouse=True)
def reset_db():
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def register_and_login(username="alice", email="alice@example.com", password="password123"):
    client.post("/auth/register", json={"username": username, "email": email, "password": password})
    resp = client.post("/auth/login", json={"username": username, "password": password})
    return resp.json()["access_token"]


def auth_headers(token):
    return {"Authorization": f"Bearer {token}"}


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_health():
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_register_user():
    resp = client.post("/auth/register", json={
        "username": "bob",
        "email": "bob@example.com",
        "password": "secret",
    })
    assert resp.status_code == 201
    assert resp.json()["username"] == "bob"


def test_register_duplicate_username():
    payload = {"username": "bob", "email": "bob@example.com", "password": "secret"}
    client.post("/auth/register", json=payload)
    resp = client.post("/auth/register", json={**payload, "email": "bob2@example.com"})
    assert resp.status_code == 400


def test_login_success():
    client.post("/auth/register", json={"username": "alice", "email": "alice@example.com", "password": "pw"})
    resp = client.post("/auth/login", json={"username": "alice", "password": "pw"})
    assert resp.status_code == 200
    assert "access_token" in resp.json()


def test_login_wrong_password():
    client.post("/auth/register", json={"username": "alice", "email": "alice@example.com", "password": "pw"})
    resp = client.post("/auth/login", json={"username": "alice", "password": "wrong"})
    assert resp.status_code == 401


def test_create_scan():
    token = register_and_login()
    resp = client.post("/scans", json={
        "title": "Reflected XSS in search",
        "description": "User input is echoed without sanitisation",
        "severity": "high",
        "affected_component": "GET /search",
    }, headers=auth_headers(token))
    assert resp.status_code == 201
    assert resp.json()["title"] == "Reflected XSS in search"


def test_list_scans():
    token = register_and_login()
    client.post("/scans", json={
        "title": "Test finding",
        "severity": "low",
        "affected_component": "misc",
    }, headers=auth_headers(token))
    resp = client.get("/scans", headers=auth_headers(token))
    assert resp.status_code == 200
    assert len(resp.json()) == 1


def test_search_scans():
    # TODO: add assertions for search results
    token = register_and_login()
    client.post("/scans", json={
        "title": "SQL Injection via login",
        "severity": "critical",
        "affected_component": "POST /auth/login",
    }, headers=auth_headers(token))
    resp = client.get("/scans/search?q=SQL", headers=auth_headers(token))
    assert resp.status_code == 200


def test_update_scan_status():
    token = register_and_login()
    scan_id = client.post("/scans", json={
        "title": "Open redirect",
        "severity": "medium",
        "affected_component": "redirect handler",
    }, headers=auth_headers(token)).json()["id"]

    resp = client.patch(f"/scans/{scan_id}", json={"status": "in_progress"}, headers=auth_headers(token))
    assert resp.status_code == 200
    assert resp.json()["status"] == "in_progress"


def test_delete_scan():
    token = register_and_login()
    scan_id = client.post("/scans", json={
        "title": "Stale finding",
        "severity": "low",
        "affected_component": "misc",
    }, headers=auth_headers(token)).json()["id"]

    resp = client.delete(f"/scans/{scan_id}", headers=auth_headers(token))
    assert resp.status_code == 204



# ---------------------------------------------------------------------------
# Shared report link tests
# ---------------------------------------------------------------------------

def create_test_scan(token):
    response = client.post("/scans", json={
        "title": "Shared SQL injection finding",
        "description": "A test scan that may be shared externally",
        "severity": "high",
        "cve_id": "CVE-2025-1234",
        "affected_component": "POST /login",
        "remediation_notes": "Use parameterized queries",
    }, headers=auth_headers(token))
    assert response.status_code == 201
    return response.json()["id"]


def test_create_share_requires_bearer_authentication():
    response = client.post("/scans/1/share", json={})
    assert response.status_code in (401, 403)


def test_shared_link_is_public_and_expires_after_24_hours():
    token = register_and_login()
    scan_id = create_test_scan(token)

    create_response = client.post(
        f"/scans/{scan_id}/share",
        json={},
        headers=auth_headers(token),
    )
    assert create_response.status_code == 200
    share_url = create_response.json()["share_url"]
    assert share_url.startswith("http://localhost:8000/share/")
    raw_token = share_url.rsplit("/", 1)[-1]

    db = TestingSessionLocal()
    try:
        share = db.query(models.ScanShare).filter(
            models.ScanShare.token_hash == hash_share_token(raw_token)
        ).one()
        assert share.token_hash != raw_token
        remaining = share.expires_at - datetime.utcnow()
        assert timedelta(hours=23, minutes=59) <= remaining <= timedelta(hours=24)
    finally:
        db.close()

    public_response = client.get(f"/share/{raw_token}")
    assert public_response.status_code == 200
    assert public_response.json()["id"] == scan_id
    assert public_response.json()["title"] == "Shared SQL injection finding"
    assert "owner_id" not in public_response.json()
    assert public_response.headers["cache-control"] == "no-store"


def test_password_protected_share_requires_correct_password():
    token = register_and_login()
    scan_id = create_test_scan(token)

    create_response = client.post(
        f"/scans/{scan_id}/share",
        json={"password": "external-auditor-password"},
        headers=auth_headers(token),
    )
    assert create_response.status_code == 200
    raw_token = create_response.json()["share_url"].rsplit("/", 1)[-1]

    assert client.get(f"/share/{raw_token}").status_code == 401
    assert client.get(
        f"/share/{raw_token}?password=incorrect-password"
    ).status_code == 403

    valid_response = client.get(
        f"/share/{raw_token}",
        params={"password": "external-auditor-password"},
    )
    assert valid_response.status_code == 200
    assert valid_response.json()["id"] == scan_id


def test_share_password_must_be_between_8_and_128_characters():
    token = register_and_login()
    scan_id = create_test_scan(token)
    response = client.post(
        f"/scans/{scan_id}/share",
        json={"password": "short"},
        headers=auth_headers(token),
    )
    assert response.status_code == 422


def test_user_cannot_share_another_users_scan():
    owner_token = register_and_login()
    scan_id = create_test_scan(owner_token)
    other_user_token = register_and_login(
        username="bob",
        email="bob@example.com",
        password="password123",
    )

    response = client.post(
        f"/scans/{scan_id}/share",
        json={},
        headers=auth_headers(other_user_token),
    )
    assert response.status_code == 404


def test_expired_share_link_is_rejected():
    token = register_and_login()
    scan_id = create_test_scan(token)
    create_response = client.post(
        f"/scans/{scan_id}/share",
        json={},
        headers=auth_headers(token),
    )
    raw_token = create_response.json()["share_url"].rsplit("/", 1)[-1]

    db = TestingSessionLocal()
    try:
        share = db.query(models.ScanShare).filter(
            models.ScanShare.token_hash == hash_share_token(raw_token)
        ).one()
        share.expires_at = datetime.utcnow() - timedelta(seconds=1)
        db.commit()
    finally:
        db.close()

    response = client.get(f"/share/{raw_token}")
    assert response.status_code == 404


def test_unknown_share_token_is_rejected():
    response = client.get("/share/this-is-not-a-valid-share-token")
    assert response.status_code == 404


def test_deleting_scan_revokes_existing_share_links():
    token = register_and_login()
    scan_id = create_test_scan(token)
    create_response = client.post(
        f"/scans/{scan_id}/share",
        json={},
        headers=auth_headers(token),
    )
    raw_token = create_response.json()["share_url"].rsplit("/", 1)[-1]

    delete_response = client.delete(
        f"/scans/{scan_id}",
        headers=auth_headers(token),
    )
    assert delete_response.status_code == 204
    assert client.get(f"/share/{raw_token}").status_code == 404
