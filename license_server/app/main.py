import hashlib
import json
import logging
import os
import secrets
import sqlite3
import string
import calendar
import threading
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, Field, StringConstraints
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from . import ops
from .crypto import (
    decrypt_license_code,
    decrypt_payload,
    encrypt_license_code,
    encrypt_payload,
    require_installation_key,
    validate_configuration,
)

DB_PATH = Path(os.getenv("LICENSE_DB_PATH", "/data/licenses.db"))
STATIC_PATH = Path(__file__).resolve().parent / "static"
VALID_PLANS = {"1M": 1, "6M": 6, "12M": 12, "LIFE": None}
APP_VERSION = "1.3.0"
ADMIN_SESSION_COOKIE = "autify_license_admin_session"
limiter = Limiter(key_func=get_remote_address)
ADMIN_SESSIONS: dict[str, datetime] = {}
ADMIN_LOGIN_ATTEMPTS: dict[str, list[datetime]] = {}
ADMIN_STATE_LOCK = threading.Lock()
MAX_LOGIN_ATTEMPTS = 10
MAINTENANCE_INTERVAL_SECONDS = 3600
DOCS_ENABLED = os.getenv("LICENSE_ENABLE_DOCS", "false").lower() == "true"
log = logging.getLogger("license_server")

@contextmanager
def db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH, timeout=30)
    connection.row_factory = sqlite3.Row
    try:
        yield connection
        connection.commit()
    finally:
        connection.close()


def initialize_database() -> None:
    with db() as connection:
        ops.migrate(connection)


def run_maintenance() -> None:
    """Backup giornaliero e avvisi di scadenza: un errore in uno non blocca l'altro."""
    try:
        if not (ops.backup_dir(DB_PATH) / f"licenses-{datetime.now(timezone.utc):%Y%m%d}.db").exists():
            ops.create_backup(DB_PATH)
    except Exception:
        log.exception("Backup automatico fallito")
    try:
        with db() as connection:
            ops.send_expiry_alerts(connection, datetime.now(timezone.utc))
    except Exception:
        log.exception("Controllo scadenze fallito")


def maintenance_loop(stop: threading.Event) -> None:
    delay = 60
    while not stop.wait(delay):
        run_maintenance()
        delay = MAINTENANCE_INTERVAL_SECONDS


@asynccontextmanager
async def lifespan(_app: FastAPI):
    validate_configuration()
    initialize_database()
    if not os.getenv("LICENSE_CODE_STORAGE_KEY"):
        log.warning("LICENSE_CODE_STORAGE_KEY non impostata: ruotando la chiave admin i codici salvati andrebbero persi")
    stop = threading.Event()
    worker = threading.Thread(target=maintenance_loop, args=(stop,), daemon=True)
    worker.start()
    try:
        yield
    finally:
        stop.set()
        worker.join(timeout=5)


app = FastAPI(
    title="Autify License Server",
    version=APP_VERSION,
    lifespan=lifespan,
    docs_url="/docs" if DOCS_ENABLED else None,
    redoc_url=None,
    openapi_url="/openapi.json" if DOCS_ENABLED else None,
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    if request.url.path != "/docs":
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )
    if request.url.path.startswith("/v1/admin"):
        response.headers["Cache-Control"] = "no-store"
    return response


class RequestBodyLimit:
    max_bytes = 16 * 1024

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] not in {"POST", "PUT", "PATCH"}:
            await self.app(scope, receive, send)
            return
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if len(body) + len(message["body"]) > self.max_bytes:
                response = Response(status_code=413)
                await response(scope, receive, send)
                return
            body.extend(message["body"])
            if not message.get("more_body", False):
                break

        async def bounded_receive():
            nonlocal body
            if body is None:
                return await receive()
            message = {"type": "http.request", "body": bytes(body), "more_body": False}
            body = None
            return message

        await self.app(scope, bounded_receive, send)


app.add_middleware(RequestBodyLimit)
allowed_hosts = [host.strip() for host in os.getenv("LICENSE_ALLOWED_HOSTS", "").split(",") if host.strip()]
if allowed_hosts:
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts, www_redirect=False)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.mount("/admin", StaticFiles(directory=STATIC_PATH, html=True), name="admin")


class Envelope(BaseModel):
    nonce: str = Field(max_length=32)
    ciphertext: str = Field(max_length=16384)
    key_id: str | None = Field(default=None, max_length=128)
    signature: str | None = None


class Entitlements(BaseModel):
    features: list[Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=40)]] = Field(
        default_factory=list, max_length=30
    )
    max_users: int | None = Field(default=None, ge=1, le=1_000_000)


class GenerateRequest(Entitlements):
    plan: str = Field(pattern="^(1M|6M|12M|LIFE)$")
    customer: str | None = Field(default=None, max_length=200)
    quantity: int = Field(default=1, ge=1, le=100)


class ExtendRequest(BaseModel):
    months: int = Field(ge=1, le=60)


class CustomerRequest(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    email: str | None = Field(default=None, max_length=200)
    phone: str | None = Field(default=None, max_length=60)
    contract: str | None = Field(default=None, max_length=200)
    notes: str | None = Field(default=None, max_length=4000)


class CodeRequest(BaseModel):
    code: str


class AdminLoginRequest(BaseModel):
    admin_key: str = Field(min_length=1, max_length=1000)


def admin_key_is_valid(candidate: str) -> bool:
    configured = os.getenv("LICENSE_ADMIN_KEY", "")
    return len(configured) >= 24 and bool(candidate) and secrets.compare_digest(candidate.encode("utf-8"), configured.encode("utf-8"))


def session_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def session_expiry() -> datetime:
    try:
        hours = int(os.getenv("LICENSE_ADMIN_SESSION_HOURS", "8"))
    except ValueError:
        hours = 8
    return datetime.now(timezone.utc) + timedelta(hours=max(1, min(hours, 168)))


def create_admin_session() -> tuple[str, datetime]:
    token = secrets.token_urlsafe(48)
    expires_at = session_expiry()
    now = datetime.now(timezone.utc)
    with ADMIN_STATE_LOCK:
        expired = [digest for digest, expiry in ADMIN_SESSIONS.items() if expiry <= now]
        for digest in expired:
            ADMIN_SESSIONS.pop(digest, None)
        ADMIN_SESSIONS[session_digest(token)] = expires_at
    return token, expires_at


def admin_session_is_valid(token: str) -> bool:
    if not token:
        return False
    digest = session_digest(token)
    now = datetime.now(timezone.utc)
    with ADMIN_STATE_LOCK:
        expires_at = ADMIN_SESSIONS.get(digest)
        if expires_at is None:
            return False
        if expires_at <= now:
            ADMIN_SESSIONS.pop(digest, None)
            return False
    return True


def register_admin_login_attempt(client_address: str) -> None:
    now = datetime.now(timezone.utc)
    window_start = now - timedelta(minutes=15)
    with ADMIN_STATE_LOCK:
        attempts = [attempt for attempt in ADMIN_LOGIN_ATTEMPTS.get(client_address, []) if attempt > window_start]
        if len(attempts) >= MAX_LOGIN_ATTEMPTS:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Troppi tentativi di accesso. Riprova tra alcuni minuti",
            )
        attempts.append(now)
        ADMIN_LOGIN_ATTEMPTS[client_address] = attempts


def clear_admin_login_attempts(client_address: str) -> None:
    with ADMIN_STATE_LOCK:
        ADMIN_LOGIN_ATTEMPTS.pop(client_address, None)


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def require_admin(request: Request, x_license_admin_key: str = Header(default="")) -> None:
    if x_license_admin_key:
        # Ogni tentativo con header conta come un login: stesso limite, stesso contatore.
        address = client_ip(request)
        with ADMIN_STATE_LOCK:
            window_start = datetime.now(timezone.utc) - timedelta(minutes=15)
            blocked = sum(a > window_start for a in ADMIN_LOGIN_ATTEMPTS.get(address, [])) >= MAX_LOGIN_ATTEMPTS
        if blocked or not admin_key_is_valid(x_license_admin_key):
            register_admin_login_attempt(address)
        else:
            return
    if admin_session_is_valid(request.cookies.get(ADMIN_SESSION_COOKIE, "")):
        return
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Autenticazione amministrativa richiesta")


def code_hash(code: str) -> str:
    return hashlib.sha256(code.strip().upper().encode("utf-8")).hexdigest()


def checksum(value: str) -> str:
    return hashlib.sha256(value.encode("ascii")).hexdigest()[:6].upper()


def generate_code(plan: str) -> str:
    alphabet = string.ascii_uppercase + string.digits
    random_part = "".join(secrets.choice(alphabet) for _ in range(16))
    base = f"AUTIFY-{plan}-{random_part}"
    return f"{base}-{checksum(base)}"


def normalize_code(code: str) -> str:
    normalized = code.strip().upper()
    parts = normalized.split("-")
    if len(parts) != 4 or parts[0] != "AUTIFY" or parts[1] not in VALID_PLANS or not parts[2].isascii() or checksum("-".join(parts[:3])) != parts[3]:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Codice licenza non valido")
    return normalized


def add_months(value: datetime, months: int) -> datetime:
    month_index = value.month - 1 + months
    year = value.year + month_index // 12
    month = month_index % 12 + 1
    day = min(value.day, calendar.monthrange(year, month)[1])
    return value.replace(year=year, month=month, day=day)


def consume_nonce(connection: sqlite3.Connection, nonce: str, timestamp: int) -> None:
    # BEGIN IMMEDIATE serializza check/inserimento tra processi prima di ogni altra scrittura.
    connection.execute("BEGIN IMMEDIATE")
    now = int(datetime.now(timezone.utc).timestamp())
    freshness = int(os.getenv("LICENSE_REQUEST_FRESHNESS_SECONDS", "120"))
    connection.execute("DELETE FROM request_nonces WHERE created_at < ?", (now - freshness,))
    try:
        connection.execute("INSERT INTO request_nonces(nonce, created_at) VALUES (?, ?)", (nonce, timestamp))
    except sqlite3.IntegrityError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Richiesta già elaborata") from exc
    # Il nonce resta consumato anche se la richiesta poi fallisce.
    connection.commit()
    connection.execute("BEGIN IMMEDIATE")


def public_license(row: sqlite3.Row, now: datetime) -> dict:
    expires_at = datetime.fromisoformat(row["expires_at"]) if row["expires_at"] else None
    active = row["revoked_at"] is None and row["activated_at"] is not None and row["instance_id"] is not None and (expires_at is None or expires_at > now)
    reason = "active" if active else "revoked" if row["revoked_at"] else "expired" if expires_at and expires_at <= now else "not_activated"
    return {
        "valid": active,
        "reason": reason,
        "plan": row["plan"],
        "activated_at": row["activated_at"],
        "expires_at": row["expires_at"],
        "instance_id": row["instance_id"],
        "server_time": now.isoformat(),
    }


def admin_status(row: sqlite3.Row, now: datetime) -> str:
    reason = public_license(row, now)["reason"]
    if reason == "not_activated" and row["activated_at"]:
        return "released"
    return reason


def admin_license(row: sqlite3.Row, now: datetime) -> dict:
    return {
        "id": row["id"],
        "code_suffix": row["code_suffix"],
        "plan": row["plan"],
        "customer": row["customer"],
        "created_at": row["created_at"],
        "activated_at": row["activated_at"],
        "expires_at": row["expires_at"],
        "instance_id": row["instance_id"],
        "revoked_at": row["revoked_at"],
        "status": admin_status(row, now),
        "code_available": row["encrypted_code"] is not None,
        "last_seen_at": row["last_seen_at"],
        "last_seen_ip": row["last_seen_ip"],
        "client_version": row["client_version"],
        "features": json.loads(row["features"] or "[]"),
        "max_users": row["max_users"],
    }


def license_by_ref(connection: sqlite3.Connection, ref: str) -> sqlite3.Row:
    """Trova una licenza per ID univoco oppure, se non è ambiguo, per suffisso di 6 caratteri."""
    value = ref.strip()
    if len(value) == 32:
        rows = connection.execute("SELECT * FROM licenses WHERE id = ?", (value.lower(),)).fetchall()
    else:
        suffix = value.upper()
        if len(suffix) != 6 or any(character not in string.ascii_uppercase + string.digits for character in suffix):
            raise HTTPException(status_code=400, detail="Identificativo licenza non valido")
        rows = connection.execute("SELECT * FROM licenses WHERE code_suffix = ?", (suffix,)).fetchall()
    if not rows:
        raise HTTPException(status_code=404, detail="Licenza non trovata")
    if len(rows) > 1:
        raise HTTPException(status_code=409, detail="Suffisso ambiguo: usare l'ID della licenza")
    return rows[0]


def license_by_code(connection: sqlite3.Connection, code: str) -> sqlite3.Row:
    row = connection.execute("SELECT * FROM licenses WHERE code_hash = ?", (code_hash(normalize_code(code)),)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Licenza non trovata")
    return row


def entitlements(row: sqlite3.Row) -> dict:
    """Moduli e limiti: aggiunti alla risposta solo se configurati, i client esistenti non cambiano."""
    result = {}
    if row["features"] and json.loads(row["features"]):
        result["features"] = json.loads(row["features"])
    if row["max_users"]:
        result["max_users"] = row["max_users"]
    return result


def mark_seen(connection: sqlite3.Connection, row: sqlite3.Row, request: Request, payload: dict) -> None:
    address = client_ip(request)
    if row["last_seen_ip"] and row["last_seen_ip"] != address:
        ops.record_event(connection, "ip_changed", row=row, actor="client", ip=address)
    version = payload.get("app_version")
    connection.execute(
        "UPDATE licenses SET last_seen_at = ?, last_seen_ip = ?, client_version = COALESCE(?, client_version) "
        "WHERE code_hash = ?",
        (
            datetime.now(timezone.utc).isoformat(),
            address,
            version[:40] if isinstance(version, str) else None,
            row["code_hash"],
        ),
    )


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "version": APP_VERSION}


@app.post("/v1/admin/session")
def login_admin(payload: AdminLoginRequest, request: Request, response: Response) -> dict:
    client_address = client_ip(request)
    register_admin_login_attempt(client_address)
    if not admin_key_is_valid(payload.admin_key):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Chiave amministrativa non valida")
    clear_admin_login_attempts(client_address)
    token, expires_at = create_admin_session()
    response.set_cookie(
        key=ADMIN_SESSION_COOKIE,
        value=token,
        expires=expires_at,
        httponly=True,
        secure=os.getenv("LICENSE_ADMIN_COOKIE_SECURE", "true").lower() not in {"0", "false", "no"},
        samesite="strict",
        path="/",
    )
    return {"authenticated": True, "expires_at": expires_at.isoformat()}


@app.get("/v1/admin/session", dependencies=[Depends(require_admin)])
def get_admin_session() -> dict:
    return {"authenticated": True}


@app.delete("/v1/admin/session")
def logout_admin(request: Request, response: Response) -> dict:
    token = request.cookies.get(ADMIN_SESSION_COOKIE, "")
    if token:
        with ADMIN_STATE_LOCK:
            ADMIN_SESSIONS.pop(session_digest(token), None)
    response.delete_cookie(key=ADMIN_SESSION_COOKIE, path="/", samesite="strict")
    return {"authenticated": False}


@app.get("/v1/admin/licenses", dependencies=[Depends(require_admin)])
def list_licenses(
    license_status: str | None = Query(default=None, alias="status", pattern="^(not_activated|released|active|expired|revoked)$"),
    plan: str | None = Query(default=None, pattern="^(1M|6M|12M|LIFE)$"),
    customer: str | None = Query(default=None, max_length=200),
) -> dict:
    now = datetime.now(timezone.utc)
    clauses = []
    parameters: list[str] = []
    if plan:
        clauses.append("plan = ?")
        parameters.append(plan)
    if customer:
        escaped = customer.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        clauses.append("customer LIKE ? ESCAPE '\\'")
        parameters.append(f"%{escaped}%")
    query = "SELECT * FROM licenses"
    if clauses:
        query += " WHERE " + " AND ".join(clauses)
    query += " ORDER BY created_at DESC, code_suffix ASC"
    with db() as connection:
        licenses = [admin_license(row, now) for row in connection.execute(query, parameters).fetchall()]
    if license_status:
        licenses = [license for license in licenses if license["status"] == license_status]
    return {"licenses": licenses, "total": len(licenses)}


@app.get("/v1/admin/licenses/{ref}", dependencies=[Depends(require_admin)])
def get_license(ref: str) -> dict:
    with db() as connection:
        row = license_by_ref(connection, ref)
        result = admin_license(row, datetime.now(timezone.utc))
        result["events"] = [
            dict(event)
            for event in connection.execute(
                "SELECT * FROM events WHERE license_id = ? ORDER BY seq DESC LIMIT 100", (row["id"],)
            )
        ]
    return result


@app.get("/v1/admin/licenses/{ref}/code", dependencies=[Depends(require_admin)])
def reveal_license_code(ref: str, request: Request) -> dict:
    with db() as connection:
        row = license_by_ref(connection, ref)
        if row["encrypted_code"] is None:
            raise HTTPException(status_code=404, detail="Codice licenza non disponibile")
        try:
            code = decrypt_license_code(row["encrypted_code"], row["code_hash"])
        except ValueError as exc:
            raise HTTPException(status_code=500, detail="Codice licenza non recuperabile") from exc
        if not secrets.compare_digest(code_hash(code), row["code_hash"]):
            raise HTTPException(status_code=500, detail="Codice licenza non recuperabile")
        ops.record_event(connection, "code_revealed", row=row, ip=client_ip(request))
    return JSONResponse({"code": code}, headers={"Cache-Control": "no-store"})


@app.get("/v1/admin/stats", dependencies=[Depends(require_admin)])
def license_stats() -> dict:
    now = datetime.now(timezone.utc)
    counts = {"total": 0, "not_activated": 0, "released": 0, "active": 0, "expired": 0, "revoked": 0}
    with db() as connection:
        rows = connection.execute("SELECT * FROM licenses").fetchall()
    for row in rows:
        counts["total"] += 1
        counts[admin_status(row, now)] += 1
    return counts


@app.post("/v1/admin/licenses", dependencies=[Depends(require_admin)])
def create_licenses(payload: GenerateRequest, request: Request) -> dict:
    generated = []
    now = datetime.now(timezone.utc).isoformat()
    customer = (payload.customer or "").strip() or None
    features = json.dumps(payload.features) if payload.features else None
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        for _ in range(payload.quantity):
            code = generate_code(payload.plan)
            while connection.execute("SELECT 1 FROM licenses WHERE code_suffix = ?", (code[-6:],)).fetchone():
                code = generate_code(payload.plan)
            hashed_code = code_hash(code)
            license_id = secrets.token_hex(16)
            connection.execute(
                "INSERT INTO licenses(code_hash, code_suffix, plan, customer, created_at, encrypted_code, id, features, max_users) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (hashed_code, code[-6:], payload.plan, customer, now, encrypt_license_code(code, hashed_code),
                 license_id, features, payload.max_users),
            )
            row = connection.execute("SELECT * FROM licenses WHERE id = ?", (license_id,)).fetchone()
            ops.record_event(connection, "created", row=row, ip=client_ip(request), detail=payload.plan)
            generated.append(code)
    return {"codes": generated, "plan": payload.plan}


def revoke_row(connection: sqlite3.Connection, row: sqlite3.Row, request: Request) -> None:
    if row["revoked_at"] is None:
        connection.execute(
            "UPDATE licenses SET revoked_at = ? WHERE code_hash = ?",
            (datetime.now(timezone.utc).isoformat(), row["code_hash"]),
        )
        ops.record_event(connection, "revoked", row=row, ip=client_ip(request))


def release_row(connection: sqlite3.Connection, row: sqlite3.Row, request: Request) -> None:
    if row["revoked_at"]:
        raise HTTPException(status_code=409, detail="Licenza revocata: annullare prima la revoca")
    connection.execute("UPDATE licenses SET instance_id = NULL, token_hash = NULL WHERE code_hash = ?", (row["code_hash"],))
    ops.record_event(connection, "released", row=row, ip=client_ip(request), instance_id=row["instance_id"])


@app.post("/v1/admin/licenses/revoke", dependencies=[Depends(require_admin)])
def revoke_license(payload: CodeRequest, request: Request) -> dict:
    with db() as connection:
        revoke_row(connection, license_by_code(connection, payload.code), request)
    return {"status": "revoked"}


@app.post("/v1/admin/licenses/{ref}/revoke", dependencies=[Depends(require_admin)])
def revoke_license_by_ref(ref: str, request: Request) -> dict:
    with db() as connection:
        revoke_row(connection, license_by_ref(connection, ref), request)
    return {"status": "revoked"}


@app.post("/v1/admin/licenses/{ref}/unrevoke", dependencies=[Depends(require_admin)])
def unrevoke_license(ref: str, request: Request) -> dict:
    with db() as connection:
        row = license_by_ref(connection, ref)
        if row["revoked_at"] is None:
            raise HTTPException(status_code=409, detail="La licenza non è revocata")
        connection.execute("UPDATE licenses SET revoked_at = NULL WHERE code_hash = ?", (row["code_hash"],))
        ops.record_event(connection, "unrevoked", row=row, ip=client_ip(request))
    return {"status": "unrevoked"}


@app.post("/v1/admin/licenses/release", dependencies=[Depends(require_admin)])
def release_license(payload: CodeRequest, request: Request) -> dict:
    with db() as connection:
        release_row(connection, license_by_code(connection, payload.code), request)
    return {"status": "released"}


@app.post("/v1/admin/licenses/{ref}/release", dependencies=[Depends(require_admin)])
def release_license_by_ref(ref: str, request: Request) -> dict:
    with db() as connection:
        release_row(connection, license_by_ref(connection, ref), request)
    return {"status": "released"}


@app.post("/v1/admin/licenses/{ref}/extend", dependencies=[Depends(require_admin)])
def extend_license(ref: str, payload: ExtendRequest, request: Request) -> dict:
    now = datetime.now(timezone.utc)
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        row = license_by_ref(connection, ref)
        if row["revoked_at"]:
            raise HTTPException(status_code=409, detail="Licenza revocata: annullare prima la revoca")
        if not row["expires_at"]:
            raise HTTPException(status_code=409, detail="Si possono estendere solo licenze attivate e con scadenza")
        expires_at = add_months(max(now, datetime.fromisoformat(row["expires_at"])), payload.months).isoformat()
        connection.execute("UPDATE licenses SET expires_at = ? WHERE code_hash = ?", (expires_at, row["code_hash"]))
        ops.record_event(connection, "extended", row=row, ip=client_ip(request),
                         detail=f"+{payload.months} mesi, scadenza {expires_at[:10]}")
    return {"status": "extended", "expires_at": expires_at}


@app.put("/v1/admin/licenses/{ref}/entitlements", dependencies=[Depends(require_admin)])
def set_entitlements(ref: str, payload: Entitlements, request: Request) -> dict:
    with db() as connection:
        row = license_by_ref(connection, ref)
        connection.execute(
            "UPDATE licenses SET features = ?, max_users = ? WHERE code_hash = ?",
            (json.dumps(payload.features) if payload.features else None, payload.max_users, row["code_hash"]),
        )
        ops.record_event(connection, "entitlements_changed", row=row, ip=client_ip(request))
    return {"status": "updated"}


@app.delete("/v1/admin/licenses/{ref}", dependencies=[Depends(require_admin)])
def delete_license(ref: str, request: Request, force: bool = Query(default=False)) -> dict:
    with db() as connection:
        row = license_by_ref(connection, ref)
        if public_license(row, datetime.now(timezone.utc))["reason"] == "active" and not force:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="La licenza e' attiva: ripetere la richiesta con force=true per eliminarla",
            )
        ops.record_event(connection, "deleted", row=row, ip=client_ip(request), detail=row["code_suffix"])
        connection.execute("DELETE FROM licenses WHERE code_hash = ?", (row["code_hash"],))
    return {"status": "deleted"}


@app.get("/v1/admin/events", dependencies=[Depends(require_admin)])
def list_events(limit: int = Query(default=200, ge=1, le=1000)) -> dict:
    with db() as connection:
        events = [dict(row) for row in connection.execute("SELECT * FROM events ORDER BY seq DESC LIMIT ?", (limit,))]
    return {"events": events}


@app.get("/v1/admin/anomalies", dependencies=[Depends(require_admin)])
def list_anomalies() -> dict:
    with db() as connection:
        return {"anomalies": ops.anomalies(connection, datetime.now(timezone.utc))}


@app.get("/v1/admin/customers", dependencies=[Depends(require_admin)])
def list_customers() -> dict:
    now = datetime.now(timezone.utc)
    with db() as connection:
        records = {row["name"]: dict(row) for row in connection.execute("SELECT * FROM customers")}
        rows = connection.execute("SELECT * FROM licenses WHERE customer IS NOT NULL AND customer != ''").fetchall()
    for record in records.values():
        record.update(licenses=0, active=0)
    for row in rows:
        record = records.setdefault(
            row["customer"],
            {"name": row["customer"], "email": None, "phone": None, "contract": None, "notes": None, "licenses": 0, "active": 0},
        )
        record["licenses"] += 1
        record["active"] += admin_status(row, now) == "active"
    return {"customers": sorted(records.values(), key=lambda item: item["name"].casefold())}


@app.put("/v1/admin/customers", dependencies=[Depends(require_admin)])
def save_customer(payload: CustomerRequest, request: Request) -> dict:
    name = payload.name.strip()
    if not name:
        raise HTTPException(status_code=422, detail="Nome cliente obbligatorio")
    with db() as connection:
        connection.execute(
            "INSERT INTO customers(name, email, phone, contract, notes) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(name) DO UPDATE SET email = excluded.email, phone = excluded.phone, "
            "contract = excluded.contract, notes = excluded.notes",
            (name, payload.email, payload.phone, payload.contract, payload.notes),
        )
        ops.record_event(connection, "customer_saved", ip=client_ip(request), detail=name)
    return {"status": "saved"}


@app.get("/v1/admin/backup", dependencies=[Depends(require_admin)])
def download_backup(request: Request) -> FileResponse:
    with db() as connection:
        ops.record_event(connection, "backup_downloaded", ip=client_ip(request))
    path = ops.create_backup(DB_PATH)
    return FileResponse(path, filename=path.name, media_type="application/octet-stream")


@app.post("/v1/activate", response_model=Envelope, response_model_exclude_none=True)
@limiter.limit(os.getenv("LICENSE_ACTIVATE_RATE_LIMIT", "10/minute"))
def activate(request: Request, envelope: Envelope) -> dict:
    payload = decrypt_payload(envelope.model_dump(), operation="activate")
    code = normalize_code(str(payload.get("code", "")))
    instance_id = str(payload.get("instance_id", ""))
    if len(instance_id) < 16:
        raise HTTPException(status_code=400, detail="Identificativo istanza non valido")

    key_id = envelope.key_id
    require_installation_key(instance_id, key_id)
    now = datetime.now(timezone.utc)
    with db() as connection:
        consume_nonce(connection, payload["request_nonce"], int(payload["timestamp"]))
        row = connection.execute("SELECT * FROM licenses WHERE code_hash = ?", (code_hash(code),)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Licenza non trovata")
        if row["revoked_at"]:
            raise HTTPException(status_code=403, detail="Licenza revocata")
        if row["instance_id"] and row["instance_id"] != instance_id:
            ops.record_event(connection, "activation_rejected", row=row, actor="client",
                             ip=client_ip(request), instance_id=instance_id[:128])
            connection.commit()
            raise HTTPException(
                status_code=409,
                detail=(
                    "Licenza già attiva su un'altra installazione. "
                    "Disattivarla dalla precedente installazione prima di procedere."
                ),
            )
        if row["expires_at"] and datetime.fromisoformat(row["expires_at"]) <= now:
            raise HTTPException(status_code=403, detail="Licenza scaduta")
        opaque_token = secrets.token_urlsafe(32)
        if not row["activated_at"]:
            months = VALID_PLANS[row["plan"]]
            expires_at = add_months(now, months).isoformat() if months else None
            connection.execute(
                "UPDATE licenses SET instance_id = ?, activated_at = ?, expires_at = ?, token_hash = ? WHERE code_hash = ?",
                (instance_id, now.isoformat(), expires_at, code_hash(opaque_token), code_hash(code)),
            )
        else:
            connection.execute(
                "UPDATE licenses SET instance_id = ?, token_hash = ? WHERE code_hash = ?",
                (instance_id, code_hash(opaque_token), code_hash(code)),
            )
        row = connection.execute("SELECT * FROM licenses WHERE code_hash = ?", (code_hash(code),)).fetchone()
        mark_seen(connection, row, request, payload)
        ops.record_event(connection, "activated", row=row, actor="client", ip=client_ip(request),
                         instance_id=instance_id[:128])
        result = public_license(row, now)
        result.update(entitlements(row))
        result["license_token"] = opaque_token
    if key_id is not None:
        result["request_nonce"] = payload["request_nonce"]
    return encrypt_payload(result, key_id=key_id, operation="activate", sign_response=True)


@app.post("/v1/deactivate", response_model=Envelope, response_model_exclude_none=True)
@limiter.limit(os.getenv("LICENSE_ACTIVATE_RATE_LIMIT", "10/minute"))
def deactivate(request: Request, envelope: Envelope) -> dict:
    payload = decrypt_payload(envelope.model_dump(), operation="deactivate")
    instance_id = str(payload.get("instance_id", ""))
    token = str(payload.get("license_token", ""))
    key_id = envelope.key_id
    require_installation_key(instance_id, key_id)
    now = datetime.now(timezone.utc)
    with db() as connection:
        consume_nonce(connection, payload["request_nonce"], int(payload["timestamp"]))
        token_digest = code_hash(token)
        row = connection.execute(
            "SELECT * FROM licenses WHERE token_hash = ?", (token_digest,)
        ).fetchone()
        if row is None or row["instance_id"] != instance_id or row["revoked_at"]:
            result = {"valid": False, "reason": "unauthorized", "server_time": now.isoformat()}
        else:
            connection.execute(
                "UPDATE licenses SET instance_id = NULL, token_hash = NULL "
                "WHERE token_hash = ?",
                (token_digest,),
            )
            ops.record_event(connection, "deactivated", row=row, actor="client", ip=client_ip(request),
                             instance_id=instance_id[:128])
            result = {"valid": True, "reason": "deactivated", "server_time": now.isoformat()}
    if key_id is not None:
        result["request_nonce"] = payload["request_nonce"]
    return encrypt_payload(result, key_id=key_id, operation="deactivate", sign_response=True)


@app.post("/v1/validate", response_model=Envelope, response_model_exclude_none=True)
@limiter.limit(os.getenv("LICENSE_VALIDATE_RATE_LIMIT", "60/minute"))
def validate(request: Request, envelope: Envelope) -> dict:
    payload = decrypt_payload(envelope.model_dump(), operation="validate")
    instance_id = str(payload.get("instance_id", ""))
    token = str(payload.get("license_token", ""))
    key_id = envelope.key_id
    require_installation_key(instance_id, key_id)
    now = datetime.now(timezone.utc)
    with db() as connection:
        consume_nonce(connection, payload["request_nonce"], int(payload["timestamp"]))
        token_digest = code_hash(token)
        row = connection.execute(
            "SELECT * FROM licenses WHERE token_hash = ? OR (token_hash IS NULL AND code_hash = ?)",
            (token_digest, token),
        ).fetchone()
        if row is None or row["instance_id"] != instance_id:
            result = {"valid": False, "reason": "license_not_found", "server_time": now.isoformat()}
        else:
            result = public_license(row, now)
            if result["valid"]:
                mark_seen(connection, row, request, payload)
                result.update(entitlements(row))
    if key_id is not None:
        result["request_nonce"] = payload["request_nonce"]
    return encrypt_payload(result, key_id=key_id, operation="validate", sign_response=True)