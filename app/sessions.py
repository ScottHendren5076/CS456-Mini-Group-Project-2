"""Server-side session store (Requirements 1, 2 and 3).

* Session ids: secrets.token_urlsafe(32) = 256 bits from the OS CSPRNG.
* State lives in the SQLite `sessions` table; only SHA-256(token) is stored.
* validate_session() is called on EVERY request that carries a session cookie.
"""
import hashlib
import secrets
import time
from dataclasses import dataclass

from flask import current_app

from .db import get_db

MAX_TOKEN_LEN = 128


def _now():
    return time.time()


def hash_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_session(user_id, ip_range):
    """Create a brand-new session (always a new id => no session fixation). Returns (token, csrf)."""
    db = get_db()
    token = secrets.token_urlsafe(32)  # 256 bits of CSPRNG randomness
    csrf = secrets.token_urlsafe(32)
    now = _now()
    db.execute(
        "INSERT INTO sessions (session_hash, user_id, csrf_token, ip_range, created_at, last_activity)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        (hash_token(token), user_id, csrf, ip_range, now, now),
    )
    db.commit()
    return token, csrf


def destroy_session(token):
    """Immediately delete server-side session state (logout / invalidation)."""
    db = get_db()
    db.execute("DELETE FROM sessions WHERE session_hash = ?", (hash_token(token),))
    db.commit()


@dataclass
class SessionResult:
    ok: bool
    reason: str = "ok"            # ok | invalid | expired | ip_mismatch
    user: object = None           # sqlite3.Row of the user (when ok, or for logging otherwise)
    csrf_token: str = None
    session_ref: str = None       # first 8 hex chars of the hash, safe to log
    stored_range: str = None


def validate_session(token, request_ip_range):
    db = get_db()
    if not token or len(token) > MAX_TOKEN_LEN:
        return SessionResult(False, "invalid")
    h = hash_token(token)
    row = db.execute(
        "SELECT s.*, u.username, u.role, u.id AS uid FROM sessions s JOIN users u ON u.id = s.user_id"
        " WHERE s.session_hash = ?",
        (h,),
    ).fetchone()
    if row is None:
        return SessionResult(False, "invalid")

    ref = h[:8]
    now = _now()
    user = {"id": row["uid"], "username": row["username"], "role": row["role"]}

    # Requirement 2: sliding 5-minute inactivity limit.
    if now - row["last_activity"] > current_app.config["INACTIVITY_SECONDS"]:
        db.execute("DELETE FROM sessions WHERE session_hash = ?", (h,))
        db.commit()
        return SessionResult(False, "expired", user=user, session_ref=ref)

    # Requirement 3: IP-range binding.
    if row["ip_range"] != request_ip_range:
        db.execute("DELETE FROM sessions WHERE session_hash = ?", (h,))
        db.commit()
        return SessionResult(False, "ip_mismatch", user=user, session_ref=ref, stored_range=row["ip_range"])

    db.execute("UPDATE sessions SET last_activity = ? WHERE session_hash = ?", (now, h))
    db.commit()
    return SessionResult(True, "ok", user=user, csrf_token=row["csrf_token"], session_ref=ref)


def purge_expired():
    db = get_db()
    db.execute("DELETE FROM sessions WHERE last_activity < ?", (_now() - current_app.config["INACTIVITY_SECONDS"],))
    db.commit()
