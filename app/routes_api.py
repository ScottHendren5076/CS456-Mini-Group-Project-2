"""JSON API. Every route validates the session (before_request) and authorizes server-side."""
from flask import Blueprint, g, jsonify, request

from . import auth, items, sessions
from .authz import admin_required, load_item_for_read, load_item_for_write, login_required
from .db import get_db
from .ip_utils import client_ip_range
from .security_log import log_event

bp = Blueprint("api", __name__, url_prefix="/api")


@bp.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    username, password = data.get("username"), data.get("password")
    user = auth.verify_credentials(username, password)
    if user is None:
        log_event("login_failure", username=username if isinstance(username, str) else None,
                  ip=auth.get_client_ip(), details="bad credentials (api)")
        return jsonify(error="Invalid username or password."), 401
    token, csrf = auth.start_session(user)
    resp = jsonify(username=user["username"], role=user["role"], csrf_token=csrf)
    auth.set_session_cookie(resp, token)
    return resp


@bp.post("/logout")
@login_required
def logout():
    from flask import current_app
    token = request.cookies.get(current_app.config["SESSION_COOKIE_NAME"])
    sessions.destroy_session(token)
    log_event("logout", user_id=g.user["id"], username=g.user["username"], ip=auth.get_client_ip(),
              session_ref=g.session_ref)
    resp = jsonify(message="Logged out.")
    auth.clear_session_cookie(resp)
    return resp


@bp.get("/me")
def me():
    if g.user is None:
        return jsonify(authenticated=False, role="anonymous")
    return jsonify(authenticated=True, **g.user, csrf_token=g.csrf_token)


@bp.get("/items")
def list_items():
    rows = items.list_items(g.user, q=request.args.get("q"), scope=request.args.get("scope"))
    return jsonify([items.to_dict(r) for r in rows])


@bp.post("/items")
@login_required
def create_item():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="JSON object body required."), 400
    clean, errors = items.validate(data)
    if errors:
        return jsonify(errors=errors), 400
    new_id = items.create_item(g.user["id"], clean)
    return jsonify(items.to_dict(load_item_for_read(new_id))), 201


@bp.get("/items/<int:item_id>")
def get_item(item_id):
    return jsonify(items.to_dict(load_item_for_read(item_id)))


@bp.route("/items/<int:item_id>", methods=["PUT", "PATCH"])
def update_item(item_id):
    item = load_item_for_write(item_id)  # ownership / admin check -> 403
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="JSON object body required."), 400
    clean, errors = items.validate(data, partial=True)
    if errors:
        return jsonify(errors=errors), 400
    items.update_item(item["id"], clean)
    return jsonify(items.to_dict(load_item_for_read(item_id)))


@bp.delete("/items/<int:item_id>")
def delete_item(item_id):
    item = load_item_for_write(item_id)
    items.delete_item(item["id"])
    log_event("item_deleted", user_id=g.user["id"], username=g.user["username"], ip=auth.get_client_ip(),
              details=f"item_id={item['id']} owner={item['owner']}")
    return jsonify(message="Deleted.")


@bp.get("/admin/users")
@admin_required
def admin_users():
    rows = get_db().execute(
        "SELECT u.id, u.username, u.role, u.created_at, (SELECT COUNT(*) FROM items i WHERE i.owner_id = u.id) AS item_count"
        " FROM users u ORDER BY u.id").fetchall()
    return jsonify([dict(r) for r in rows])


@bp.get("/admin/security-log")
@admin_required
def admin_security_log():
    limit = min(max(request.args.get("limit", 200, type=int), 1), 1000)
    rows = get_db().execute("SELECT * FROM security_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return jsonify([dict(r) for r in rows])


@bp.get("/admin/sessions")
@admin_required
def admin_sessions():
    rows = get_db().execute(
        "SELECT substr(s.session_hash,1,8) AS session_ref, u.username, s.ip_range, s.created_at, s.last_activity"
        " FROM sessions s JOIN users u ON u.id = s.user_id ORDER BY s.created_at DESC").fetchall()
    return jsonify([dict(r) for r in rows])
