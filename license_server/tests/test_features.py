import json
import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from test_license_server import _request_payload
from app import main, ops
from app.crypto import decrypt_license_code, decrypt_payload, encrypt_license_code
from app.rekey import rekey

HEADERS = {"X-License-Admin-Key": os.environ["LICENSE_ADMIN_KEY"]}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "features.db")
    main.limiter.reset()
    main.ADMIN_LOGIN_ATTEMPTS.clear()
    main.ADMIN_SESSIONS.clear()
    with TestClient(main.app) as test_client:
        yield test_client
    main.ADMIN_LOGIN_ATTEMPTS.clear()


def _new(client, **values):
    response = client.post("/v1/admin/licenses", headers=HEADERS, json={"plan": "12M", **values})
    assert response.status_code == 200
    return response.json()["codes"][0]


def _activate(client, code, instance="instance-aaaa-0001", **values):
    return client.post("/v1/activate", json=_request_payload(code=code, instance_id=instance, **values))


def _detail(client, ref):
    return client.get(f"/v1/admin/licenses/{ref}", headers=HEADERS).json()


def test_colliding_suffixes_stay_manageable_by_id(client):
    first, second = _new(client), _new(client)
    with main.db() as connection:
        connection.execute("UPDATE licenses SET code_suffix = ? WHERE code_hash = ?", (first[-6:], main.code_hash(second)))
    assert client.get(f"/v1/admin/licenses/{first[-6:]}", headers=HEADERS).status_code == 409
    for item in client.get("/v1/admin/licenses", headers=HEADERS).json()["licenses"]:
        assert client.post(f"/v1/admin/licenses/{item['id']}/revoke", headers=HEADERS).status_code == 200
        assert client.delete(f"/v1/admin/licenses/{item['id']}", headers=HEADERS).status_code == 200


def test_old_database_is_migrated_with_ids(tmp_path, monkeypatch):
    path = tmp_path / "old.db"
    with sqlite3.connect(path) as connection:
        connection.execute(
            "CREATE TABLE licenses (code_hash TEXT PRIMARY KEY, code_suffix TEXT NOT NULL, plan TEXT NOT NULL, "
            "customer TEXT, created_at TEXT NOT NULL, activated_at TEXT, expires_at TEXT, instance_id TEXT, revoked_at TEXT)"
        )
        connection.execute("INSERT INTO licenses VALUES ('h1','AAAAAA','1M','A','2026-01-01',NULL,NULL,NULL,NULL)")
        connection.execute("INSERT INTO licenses VALUES ('h2','BBBBBB','1M','B','2026-01-01',NULL,NULL,NULL,NULL)")
    monkeypatch.setattr(main, "DB_PATH", path)
    main.initialize_database()
    main.initialize_database()
    with main.db() as connection:
        ids = [row["id"] for row in connection.execute("SELECT id FROM licenses")]
    assert len(set(ids)) == 2 and all(len(value) == 32 for value in ids)


def test_header_attempts_share_the_login_limit(client):
    codes = [client.get("/v1/admin/stats", headers={"X-License-Admin-Key": "wrong"}).status_code for _ in range(11)]
    assert codes == [401] * 10 + [429]
    assert client.get("/v1/admin/stats", headers=HEADERS).status_code == 429


def test_failed_request_consumes_nonce(client):
    envelope = _request_payload(code=main.generate_code("1M"), instance_id="instance-aaaa-0001")
    assert client.post("/v1/activate", json=envelope).status_code == 404
    assert client.post("/v1/activate", json=envelope).status_code == 409


def test_release_keeps_revocation_and_has_own_status(client):
    code = _new(client)
    assert _activate(client, code).status_code == 200
    ref = code[-6:]
    client.post(f"/v1/admin/licenses/{ref}/revoke", headers=HEADERS)
    assert client.post(f"/v1/admin/licenses/{ref}/release", headers=HEADERS).status_code == 409
    assert client.post("/v1/admin/licenses/release", headers=HEADERS, json={"code": code}).status_code == 409
    assert client.post(f"/v1/admin/licenses/{ref}/unrevoke", headers=HEADERS).status_code == 200
    assert client.post(f"/v1/admin/licenses/{ref}/release", headers=HEADERS).status_code == 200
    assert _detail(client, ref)["status"] == "released"


def test_extend_entitlements_and_last_seen(client):
    code = _new(client, features=["report"], max_users=5, customer="Acme")
    ref = code[-6:]
    assert client.post(f"/v1/admin/licenses/{ref}/extend", headers=HEADERS, json={"months": 1}).status_code == 409
    activation = decrypt_payload(_activate(client, code, app_version="5.16.1").json(), validate_freshness=False)
    assert activation["features"] == ["report"] and activation["max_users"] == 5
    before = _detail(client, ref)
    assert before["last_seen_at"] and before["client_version"] == "5.16.1"
    extended = client.post(f"/v1/admin/licenses/{ref}/extend", headers=HEADERS, json={"months": 6}).json()
    assert extended["expires_at"] == main.add_months(datetime.fromisoformat(before["expires_at"]), 6).isoformat()
    actions = [event["action"] for event in _detail(client, ref)["events"]]
    assert actions[0] == "extended" and "activated" in actions and "created" in actions


def test_plain_license_response_has_no_new_fields(client):
    result = decrypt_payload(_activate(client, _new(client)).json(), validate_freshness=False)
    assert set(result) == {"valid", "reason", "plan", "activated_at", "expires_at", "instance_id", "server_time", "license_token"}


def test_anomalies_customers_and_backup(client, tmp_path):
    code = _new(client, customer="Acme")
    assert _activate(client, code).status_code == 200
    for number in range(3):
        assert _activate(client, code, instance=f"instance-other-{number:04d}").status_code == 409
    found = client.get("/v1/admin/anomalies", headers=HEADERS).json()["anomalies"]
    assert found[0]["customer"] == "Acme"
    assert client.put("/v1/admin/customers", headers=HEADERS, json={"name": "Acme", "email": "it@example.com"}).status_code == 200
    customer = client.get("/v1/admin/customers", headers=HEADERS).json()["customers"][0]
    assert (customer["email"], customer["licenses"], customer["active"]) == ("it@example.com", 1, 1)
    backup = client.get("/v1/admin/backup", headers=HEADERS)
    assert backup.status_code == 200 and backup.content.startswith(b"SQLite format 3")
    assert client.get("/v1/admin/backup").status_code == 401


def test_expiry_alert_is_sent_once_per_threshold(client, monkeypatch):
    sent = []
    monkeypatch.setenv("LICENSE_ALERT_WEBHOOK_URL", "https://hooks.example.invalid/x")
    monkeypatch.setattr(ops, "_send_webhook", lambda url, payload: sent.append(payload))
    _activate(client, _new(client, plan="1M", customer="Acme"))
    soon = datetime.now(timezone.utc) + timedelta(days=25)
    with main.db() as connection:
        assert ops.send_expiry_alerts(connection, soon) == 1
        assert ops.send_expiry_alerts(connection, soon) == 0
    assert sent[0]["customer"] == "Acme"


def test_backup_rotation(client, monkeypatch):
    monkeypatch.setenv("LICENSE_BACKUP_KEEP", "2")
    directory = ops.backup_dir(main.DB_PATH)
    directory.mkdir(parents=True)
    for day in ("20200101", "20200102", "20200103"):
        (directory / f"licenses-{day}.db").write_bytes(b"x")
    main.run_maintenance()
    assert len(list(directory.glob("licenses-*.db"))) == 2


def test_rekey(client, monkeypatch):
    code = _new(client)
    new_key = secrets.token_hex(32)
    assert rekey(str(main.DB_PATH), os.environ["LICENSE_ADMIN_KEY"], new_key) == 1
    monkeypatch.setenv("LICENSE_CODE_STORAGE_KEY", new_key)
    assert client.get(f"/v1/admin/licenses/{code[-6:]}/code", headers=HEADERS).json() == {"code": code}


def test_security_headers(client):
    response = client.get("/admin/")
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
    assert client.get("/docs").status_code == 404
