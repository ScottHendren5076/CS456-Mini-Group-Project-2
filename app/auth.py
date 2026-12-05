"""Authentication module + per-request session validation hook (Requirements 1-3)."""
import hmac

from flask import current_app, g, request
from werkzeug.security import check_password_hash, generate_password_hash

from . import sessions
from .db import get_db
from .ip_utils import client_ip_range
from .security_log import log_event

PASSWORD_METHOD = "pbkdf2:sha256:600000"  # portable (no scrypt/OpenSSL dependency)
_DUMMY_HASH = generate_password_hash("dummy-password-for-timing", method=PASSWORD_METHOD)

# Endpoints that stay reachable with a stale cookie (so the user can log in again).
SESSION_EXEMPT_ENDPOINTS = {"static", "web.login", "api.login", "web.health"}


def hash_password(password):
    return generate_password_hash(password, method=PASSWORD_METHOD)


def get_client_ip():
    """Direct peer address. X-Forwarded-For is deliberately NOT trusted."""
    if current_app.config["ALLOW_DEMO_IP_HEADER"]:
        demo = request.headers.get("X-Demo-Client-IP")
        if demo:
            return demo
    return request.remote_addr or ""


def verify_credentials(username, password):
    """Requirement 1: verify credentials. Returns user row or None (constant-ish time)."""
    if not isinstance(username, str) or not isinstance(password, str) or len(username) > 64 or len(password) > 256:
        check_password_hash(_DUMMY_HASH, "x")
        return None
    user = get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if user is None:
        check_password_hash(_DUMMY_HASH, password)
        return None
    if not check_password_hash(user["password_hash"], password):
        return None
    return user


def start_session(user):
    """Issue a NEW session id bound to the client's IP range. Any presented old session is destroyed."""
    old = request.cookies.get(current_app.config["SESSION_COOKIE_NAME"])
    if old:
        sessions.destroy_session(old)  # regenerate on login: old id never survives
    ip = get_client_ip()
    token, csrf = sessions.create_session(user["id"], client_ip_range(ip))
    log_event("login_success", user_id=user["id"], username=user["username"], ip=ip,
              session_ref=sessions.hash_token(token)[:8], details=f"ip_range={client_ip_range(ip)}")
    return token, csrf


def set_session_cookie(response, token):
    response.set_cookie(
        current_app.config["SESSION_COOKIE_NAME"], token,
        httponly=True, samesite="Strict", secure=current_app.config["COOKIE_SECURE"], path="/",
    )


def clear_session_cookie(response):
    response.delete_cookie(
        current_app.config["SESSION_COOKIE_NAME"], path="/",
        httponly=True, samesite="Strict", secure=current_app.config["COOKIE_SECURE"],
    )


def load_session():
    """before_request: validate the opaque session cookie on EVERY request.

    Sets g.user / g.csrf_token. Expired/invalid/replayed tokens -> 401 (except on login endpoints).
    """
    from flask import abort

    g.user = None
    g.csrf_token = None
    g.clear_cookie = False
    token = request.cookies.get(current_app.config["SESSION_COOKIE_NAME"])
    if not token:
        return
    ip = get_client_ip()
    rng = client_ip_range(ip)
    res = sessions.validate_session(token, rng)
    if res.ok:
        g.user = res.user
        g.csrf_token = res.csrf_token
        g.session_ref = res.session_ref
        return

    u = res.user or {}
    if res.reason == "ip_mismatch":
        # Requirement 3: session already deleted by validate_session; log immediately.
        log_event("session_replay_ip_mismatch", user_id=u.get("id"), username=u.get("username"), ip=ip,
                  session_ref=res.session_ref,
                  details=f"stored_range={res.stored_range} request_range={rng} path={request.path} session invalidated")
    elif res.reason == "expired":
        log_event("session_expired", user_id=u.get("id"), username=u.get("username"), ip=ip,
                  session_ref=res.session_ref, details="inactivity timeout exceeded")
    else:
        log_event("invalid_session_token", ip=ip, details=f"path={request.path}")
    g.clear_cookie = True
    if request.endpoint in SESSION_EXEMPT_ENDPOINTS:
        return
    abort(401)


def after_request(response):
    if getattr(g, "clear_cookie", False):
        clear_session_cookie(response)
    return response


def constant_time_equal(a, b):
    return bool(a) and bool(b) and hmac.compare_digest(a.encode(), b.encode())
