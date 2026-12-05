"""CSRF protection for state-changing requests (Requirement 4 hardening).

* Authenticated: per-session token (stored server-side) must be sent in the `csrf_token`
  form field or the `X-CSRF-Token` header.
* Login form (no session yet): double-submit cookie `gnomes_login_csrf`.
* JSON login endpoint: requires Content-Type: application/json (not sendable cross-site
  by a plain HTML form; cookies are SameSite=Strict anyway).
"""
import secrets

from flask import abort, current_app, g, request

from .auth import constant_time_equal
from .security_log import log_event

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def submitted_token():
    return request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")


def new_login_token():
    return secrets.token_urlsafe(32)


def check_login_form_csrf():
    cookie = request.cookies.get(current_app.config["LOGIN_CSRF_COOKIE_NAME"])
    if not constant_time_equal(cookie, submitted_token()):
        log_event("csrf_failure", ip=request.remote_addr, details="login form")
        abort(403, description="CSRF token missing or invalid.")


def csrf_protect():
    """before_request (runs after load_session)."""
    if request.method in SAFE_METHODS:
        return
    ep = request.endpoint
    if ep == "api.login":
        if not request.is_json:
            abort(415, description="Content-Type must be application/json.")
        return
    if ep == "web.login":
        check_login_form_csrf()
        return
    if g.user is None:
        return  # anonymous: authorization layer answers 403
    if not constant_time_equal(g.csrf_token, submitted_token()):
        log_event("csrf_failure", user_id=g.user["id"], username=g.user["username"],
                  ip=request.remote_addr, details=f"{request.method} {request.path}")
        abort(403, description="CSRF token missing or invalid.")
