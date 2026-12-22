"""Registro eventi, radar anomalie, backup, avvisi di scadenza e migrazione dello schema."""
import json
import logging
import os
import smtplib
import sqlite3
import threading
import urllib.request
from collections import Counter
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path

log = logging.getLogger("license_server")

LICENSE_COLUMNS = {
    "token_hash": "TEXT",
    "encrypted_code": "TEXT",
    "id": "TEXT",
    "last_seen_at": "TEXT",
    "last_seen_ip": "TEXT",
    "client_version": "TEXT",
    "features": "TEXT",
    "max_users": "INTEGER",
}


def migrate(connection: sqlite3.Connection) -> None:
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS licenses (
            code_hash TEXT PRIMARY KEY,
            code_suffix TEXT NOT NULL,
            plan TEXT NOT NULL,
            customer TEXT,
            created_at TEXT NOT NULL,
            activated_at TEXT,
            expires_at TEXT,
            instance_id TEXT,
            revoked_at TEXT,
            encrypted_code TEXT
        );
        CREATE TABLE IF NOT EXISTS request_nonces (
            nonce TEXT PRIMARY KEY,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS events (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            action TEXT NOT NULL,
            license_id TEXT,
            customer TEXT,
            actor TEXT NOT NULL,
            ip TEXT,
            instance_id TEXT,
            detail TEXT
        );
        CREATE TABLE IF NOT EXISTS customers (
            name TEXT PRIMARY KEY,
            email TEXT,
            phone TEXT,
            contract TEXT,
            notes TEXT
        );
        CREATE TABLE IF NOT EXISTS sent_alerts (
            license_id TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            threshold INTEGER NOT NULL,
            PRIMARY KEY (license_id, expires_at, threshold)
        );
        CREATE INDEX IF NOT EXISTS idx_license_instance ON licenses(instance_id);
        CREATE INDEX IF NOT EXISTS idx_events_license ON events(license_id);
        """
    )
    columns = {row["name"] for row in connection.execute("PRAGMA table_info(licenses)")}
    for name, kind in LICENSE_COLUMNS.items():
        if name not in columns:
            connection.execute(f"ALTER TABLE licenses ADD COLUMN {name} {kind}")
    connection.execute("UPDATE licenses SET id = lower(hex(randomblob(16))) WHERE id IS NULL")
    connection.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_license_token ON licenses(token_hash)")
    connection.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_license_id ON licenses(id)")


def record_event(
    connection: sqlite3.Connection,
    action: str,
    *,
    row: sqlite3.Row | None = None,
    actor: str = "admin",
    ip: str | None = None,
    instance_id: str | None = None,
    detail: str | None = None,
) -> None:
    connection.execute(
        "INSERT INTO events(created_at, action, license_id, customer, actor, ip, instance_id, detail) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            datetime.now(timezone.utc).isoformat(),
            action,
            row["id"] if row is not None else None,
            row["customer"] if row is not None else None,
            actor,
            ip,
            instance_id,
            detail,
        ),
    )


def anomalies(connection: sqlite3.Connection, now: datetime) -> list[dict]:
    """Segnali di possibile condivisione o clonazione di una licenza negli ultimi 30 giorni."""
    since = (now - timedelta(days=30)).isoformat()
    events = connection.execute(
        "SELECT * FROM events WHERE created_at >= ? AND license_id IS NOT NULL", (since,)
    ).fetchall()
    by_license: dict[str, list[sqlite3.Row]] = {}
    for event in events:
        by_license.setdefault(event["license_id"], []).append(event)

    found = []
    for license_id, items in by_license.items():
        row = connection.execute("SELECT * FROM licenses WHERE id = ?", (license_id,)).fetchone()
        if row is None:
            continue
        actions = Counter(item["action"] for item in items)
        instances = {item["instance_id"] for item in items if item["action"] == "activated" and item["instance_id"]}
        reasons = []
        if len(instances) >= 3:
            reasons.append(f"Attivata su {len(instances)} installazioni diverse")
        if actions["activation_rejected"] >= 3:
            reasons.append(f"{actions['activation_rejected']} tentativi da un'altra installazione")
        if actions["ip_changed"] >= 5:
            reasons.append(f"Indirizzo IP cambiato {actions['ip_changed']} volte")
        if reasons:
            found.append({"id": license_id, "customer": row["customer"], "code_suffix": row["code_suffix"], "reasons": reasons})
    return found


def backup_dir(db_path: Path) -> Path:
    return Path(os.getenv("LICENSE_BACKUP_DIR") or db_path.parent / "backups")


def create_backup(db_path: Path) -> Path:
    directory = backup_dir(db_path)
    directory.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    target = directory / f"licenses-{now:%Y%m%d}.db"
    partial = directory / f".{target.name}.{os.getpid()}-{threading.get_ident()}.partial"
    source = sqlite3.connect(db_path, timeout=30)
    destination = sqlite3.connect(partial)
    try:
        source.backup(destination)
    finally:
        destination.close()
        source.close()
    partial.replace(target)
    keep = max(1, int(os.getenv("LICENSE_BACKUP_KEEP", "14")))
    for old in sorted(directory.glob("licenses-*.db"))[:-keep]:
        old.unlink()
    return target


def _thresholds() -> list[int]:
    raw = os.getenv("LICENSE_ALERT_DAYS") or "30,7,1"
    return sorted({int(item) for item in raw.split(",") if item.strip()})


def _send_webhook(url: str, payload: dict) -> None:
    request = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"), headers={"Content-Type": "application/json"}, method="POST"
    )
    with urllib.request.urlopen(request, timeout=10):
        pass


def _send_email(subject: str, body: str) -> None:
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = os.environ["LICENSE_SMTP_FROM"]
    message["To"] = os.environ["LICENSE_ALERT_EMAIL_TO"]
    message.set_content(body)
    with smtplib.SMTP(os.environ["LICENSE_SMTP_HOST"], int(os.getenv("LICENSE_SMTP_PORT", "587")), timeout=15) as smtp:
        smtp.starttls()
        if os.getenv("LICENSE_SMTP_USER"):
            smtp.login(os.environ["LICENSE_SMTP_USER"], os.getenv("LICENSE_SMTP_PASSWORD", ""))
        smtp.send_message(message)


def alert_channels() -> list:
    channels = []
    url = os.getenv("LICENSE_ALERT_WEBHOOK_URL")
    if url:
        channels.append(lambda alert: _send_webhook(url, alert))
    if all(os.getenv(name) for name in ("LICENSE_SMTP_HOST", "LICENSE_SMTP_FROM", "LICENSE_ALERT_EMAIL_TO")):
        channels.append(lambda alert: _send_email(f"Licenza Autify in scadenza: {alert['customer']}", alert["text"]))
    return channels


def send_expiry_alerts(connection: sqlite3.Connection, now: datetime) -> int:
    channels = alert_channels()
    if not channels:
        return 0
    thresholds = _thresholds()
    sent = 0
    rows = connection.execute(
        "SELECT * FROM licenses WHERE expires_at IS NOT NULL AND revoked_at IS NULL"
    ).fetchall()
    for row in rows:
        remaining = (datetime.fromisoformat(row["expires_at"]) - now).total_seconds() / 86400
        if remaining <= 0:
            continue
        threshold = next((value for value in thresholds if remaining <= value), None)
        if threshold is None:
            continue
        key = (row["id"], row["expires_at"], threshold)
        if connection.execute(
            "SELECT 1 FROM sent_alerts WHERE license_id = ? AND expires_at = ? AND threshold = ?", key
        ).fetchone():
            continue
        customer = row["customer"] or "cliente senza nome"
        alert = {
            "event": "license_expiring",
            "customer": customer,
            "code_suffix": row["code_suffix"],
            "expires_at": row["expires_at"],
            "days_left": int(remaining) + 1,
            "text": f"La licenza ••••-{row['code_suffix']} di {customer} scade il {row['expires_at'][:10]}.",
        }
        delivered = False
        for channel in channels:
            try:
                channel(alert)
                delivered = True
            except Exception:
                log.exception("Invio avviso di scadenza fallito")
        if delivered:
            connection.execute("INSERT INTO sent_alerts VALUES (?, ?, ?)", key)
            connection.commit()
            sent += 1
    return sent
