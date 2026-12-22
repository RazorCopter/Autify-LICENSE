"""Ricifra i codici salvati dopo un cambio di chiave di archiviazione.

Uso (con il servizio fermo o in manutenzione):
    LICENSE_OLD_CODE_STORAGE_KEY=<vecchia> LICENSE_CODE_STORAGE_KEY=<nuova> python -m app.rekey

Se finora non era impostata LICENSE_CODE_STORAGE_KEY, la vecchia chiave è LICENSE_ADMIN_KEY.
"""
import os
import sqlite3
import sys

from .crypto import decrypt_license_code, encrypt_license_code


def rekey(db_path: str, old_key: str, new_key: str) -> int:
    if len(old_key) < 24 or len(new_key) < 24:
        raise SystemExit("Entrambe le chiavi devono avere almeno 24 caratteri")
    previous = os.environ.get("LICENSE_CODE_STORAGE_KEY")
    connection = sqlite3.connect(db_path, timeout=30)
    try:
        connection.execute("BEGIN IMMEDIATE")
        rows = connection.execute(
            "SELECT code_hash, encrypted_code FROM licenses WHERE encrypted_code IS NOT NULL"
        ).fetchall()
        for code_hash, encrypted in rows:
            os.environ["LICENSE_CODE_STORAGE_KEY"] = old_key
            code = decrypt_license_code(encrypted, code_hash)
            os.environ["LICENSE_CODE_STORAGE_KEY"] = new_key
            connection.execute(
                "UPDATE licenses SET encrypted_code = ? WHERE code_hash = ?",
                (encrypt_license_code(code, code_hash), code_hash),
            )
        connection.commit()
        return len(rows)
    finally:
        connection.close()
        if previous is None:
            os.environ.pop("LICENSE_CODE_STORAGE_KEY", None)
        else:
            os.environ["LICENSE_CODE_STORAGE_KEY"] = previous


if __name__ == "__main__":
    try:
        count = rekey(
            os.getenv("LICENSE_DB_PATH", "/data/licenses.db"),
            os.getenv("LICENSE_OLD_CODE_STORAGE_KEY", ""),
            os.getenv("LICENSE_CODE_STORAGE_KEY", ""),
        )
    except ValueError:
        sys.exit("La vecchia chiave non decifra i codici: nessuna modifica salvata")
    print(f"Ricifrati {count} codici")
