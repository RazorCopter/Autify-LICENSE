import base64
import hashlib
import json
import os
import time
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import HTTPException, status


def _secret(name: str, secret: str, minimum: int) -> str:
    if len(secret) < minimum or secret.strip() != secret or secret.upper().startswith("CAMBIA_CON_"):
        raise RuntimeError(f"{name}: configurare un segreto casuale valido")
    return secret


def _installation_keys() -> dict[str, str]:
    keys = json.loads(os.getenv("LICENSE_INSTALLATION_KEYS") or "{}")
    if not isinstance(keys, dict):
        raise RuntimeError("LICENSE_INSTALLATION_KEYS deve essere un oggetto JSON")
    return keys


def require_installation_key(instance_id: str, key_id: str | None) -> None:
    if key_id is not None and key_id != instance_id:
        raise HTTPException(status_code=403, detail="Credenziale non associata all'istanza")
    if key_id is None and instance_id in _installation_keys():
        raise HTTPException(status_code=401, detail="Credenziale per installazione obbligatoria")


def _legacy_enabled() -> bool:
    return os.getenv("LICENSE_ALLOW_SHARED_SECRET", "true").lower() == "true"


def _signing_key() -> Ed25519PrivateKey | None:
    configured = os.getenv("LICENSE_RESPONSE_SIGNING_KEY", "")
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(configured)) if configured else None


def validate_configuration() -> None:
    admin = _secret("LICENSE_ADMIN_KEY", os.getenv("LICENSE_ADMIN_KEY", ""), 24)
    shared = os.getenv("LICENSE_SHARED_SECRET", "")
    keys = _installation_keys()
    if _legacy_enabled():
        _secret("LICENSE_SHARED_SECRET", shared, 32)
    elif not keys:
        raise RuntimeError("Configurare almeno una chiave per installazione")
    if keys and _signing_key() is None:
        raise RuntimeError("Configurare LICENSE_RESPONSE_SIGNING_KEY per le installazioni registrate")
    _signing_key()
    freshness = int(os.getenv("LICENSE_REQUEST_FRESHNESS_SECONDS", "120"))
    if not 1 <= freshness <= 600:
        raise RuntimeError("LICENSE_REQUEST_FRESHNESS_SECONDS deve essere tra 1 e 600")
    storage = os.getenv("LICENSE_CODE_STORAGE_KEY")
    if storage:
        _secret("LICENSE_CODE_STORAGE_KEY", storage, 24)
        if storage == shared:
            raise RuntimeError("La chiave di archiviazione deve essere riservata al server")
    used = {admin, storage}
    if shared:
        if shared == admin:
            raise RuntimeError("La chiave amministrativa e il segreto condiviso devono essere distinti")
        used.add(shared)
    for instance_id, secret in keys.items():
        if not 16 <= len(instance_id) <= 128 or not isinstance(secret, str):
            raise RuntimeError("Installazione non valida in LICENSE_INSTALLATION_KEYS")
        if _secret("LICENSE_INSTALLATION_KEYS", secret, 32) in used:
            raise RuntimeError("Le chiavi per installazione devono essere distinte")
        used.add(secret)


def _key(key_id: str | None = None) -> bytes:
    if key_id is None:
        if not _legacy_enabled():
            raise HTTPException(status_code=401, detail="Credenziale per installazione obbligatoria")
        secret = os.getenv("LICENSE_SHARED_SECRET", "")
    else:
        secret = _installation_keys().get(key_id)
        if secret is None:
            raise HTTPException(status_code=401, detail="Credenziale per installazione non valida")
    return hashlib.sha256(secret.encode("utf-8")).digest()


def _license_code_key() -> bytes:
    secret = os.getenv("LICENSE_CODE_STORAGE_KEY") or os.getenv("LICENSE_ADMIN_KEY", "")
    if len(secret) < 24:
        raise RuntimeError("LICENSE_ADMIN_KEY deve contenere almeno 24 caratteri")
    return hashlib.sha256(b"autify-license-code-storage-v1\0" + secret.encode("utf-8")).digest()


def encrypt_license_code(code: str, code_hash: str) -> str:
    nonce = os.urandom(12)
    ciphertext = AESGCM(_license_code_key()).encrypt(nonce, code.encode("utf-8"), code_hash.encode("ascii"))
    return base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")


def decrypt_license_code(encrypted_code: str, code_hash: str) -> str:
    try:
        encrypted = base64.b64decode(encrypted_code, altchars=b"-_", validate=True)
        if len(encrypted) < 29:
            raise ValueError("Codice cifrato non valido")
        plaintext = AESGCM(_license_code_key()).decrypt(
            encrypted[:12], encrypted[12:], code_hash.encode("ascii")
        )
        return plaintext.decode("utf-8")
    except (InvalidTag, ValueError, UnicodeDecodeError) as exc:
        raise ValueError("Codice cifrato non valido") from exc


def _context(key_id: str | None, operation: str, direction: str) -> bytes | None:
    if key_id is None:
        return None
    return json.dumps([direction, operation, key_id], separators=(",", ":"), ensure_ascii=True).encode("ascii")


def encrypt_payload(
    payload: dict[str, Any], *, key_id: str | None = None, operation: str = "", sign_response: bool = False
) -> dict[str, str]:
    nonce = os.urandom(12)
    plaintext = json.dumps(payload, separators=(",", ":"), default=str).encode("utf-8")
    direction = "response" if sign_response else "request"
    ciphertext = AESGCM(_key(key_id)).encrypt(nonce, plaintext, _context(key_id, operation, direction))
    envelope = {
        "nonce": base64.urlsafe_b64encode(nonce).decode("ascii"),
        "ciphertext": base64.urlsafe_b64encode(ciphertext).decode("ascii"),
    }
    if key_id is not None:
        envelope["key_id"] = key_id
        if sign_response:
            signing_key = _signing_key()
            signed = json.dumps([operation, key_id, envelope["nonce"], envelope["ciphertext"]], separators=(",", ":"), ensure_ascii=True).encode("ascii")
            envelope["signature"] = base64.urlsafe_b64encode(signing_key.sign(signed)).decode("ascii")
    return envelope


def decrypt_payload(
    envelope: dict[str, Any], *, validate_freshness: bool = True, operation: str = ""
) -> dict[str, Any]:
    key_id = envelope.get("key_id")
    direction = "request" if validate_freshness else "response"
    try:
        nonce = base64.b64decode(envelope["nonce"], altchars=b"-_", validate=True)
        ciphertext = base64.b64decode(envelope["ciphertext"], altchars=b"-_", validate=True)
        if len(nonce) != 12:
            raise ValueError("Nonce AES non valido")
        data = AESGCM(_key(key_id)).decrypt(nonce, ciphertext, _context(key_id, operation, direction))
        payload = json.loads(data.decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("Oggetto JSON richiesto")
    except (KeyError, ValueError, TypeError, InvalidTag) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Payload cifrato non valido") from exc

    if validate_freshness:
        timestamp = payload.get("timestamp")
        request_nonce = payload.get("request_nonce")
        freshness_seconds = int(os.getenv("LICENSE_REQUEST_FRESHNESS_SECONDS", "120"))
        if type(timestamp) is not int or abs(int(time.time()) - timestamp) > freshness_seconds:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Timestamp richiesta non valido")
        if not isinstance(request_nonce, str) or not 16 <= len(request_nonce) <= 128:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Nonce richiesta non valido")
    return payload
