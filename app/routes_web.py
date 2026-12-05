"""HTML UI (server-rendered Jinja templates, autoescaped)."""
from datetime import datetime

from flask import (Blueprint, current_app, g, jsonify, make_response, redirect, render_template, request,
                   url_for)

from . import auth, csrf, items, sessions
from .authz import admin_required, load_item_for_read, load_item_for_write, login_required
from .db import get_db
from .security_log import log_event

bp = Blueprint("web", __name__)


@bp.app_template_filter("ts")
def fmt_ts(value):
    return datetime.fromtimestamp(value).strftime("%Y-%m-%d %H:%M:%S") if value else ""


@bp.get("/healthz")
def health():
    return jsonify(status="ok")


@bp.get("/")
def index():
    q = (request.args.get("q") or "").strip()[:100]
    scope = request.args.get("scope")
    rows = items.list_items(g.user, q=q, scope=scope)
    return render_template("index.html", items=rows, q=q, scope=scope)


def _render_login(error=None, status=200):
    token = csrf.new_login_token()
    resp = make_response(render_template("login.html", error=error, login_csrf=token), status)
    resp.set_cookie(current_app.config["LOGIN_CSRF_COOKIE_NAME"], token, httponly=True, samesite="Strict",
                    secure=current_app.config["COOKIE_SECURE"], path="/")
    return resp


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return _render_login()
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    user = auth.verify_credentials(username, password)
    if user is None:
        log_event("login_failure", username=username[:64], ip=auth.get_client_ip(), details="bad credentials (web)")
        return _render_login("Invalid username or password.", 401)
    token, _csrf = auth.start_session(user)
    resp = redirect(url_for("web.index"))
    auth.set_session_cookie(resp, token)
    resp.delete_cookie(current_app.config["LOGIN_CSRF_COOKIE_NAME"], path="/")
    return resp


@bp.post("/logout")
@login_required
def logout():
    token = request.cookies.get(current_app.config["SESSION_COOKIE_NAME"])
    sessions.destroy_session(token)  # immediate server-side invalidation
    log_event("logout", user_id=g.user["id"], username=g.user["username"], ip=auth.get_client_ip(),
              session_ref=g.session_ref)
    resp = redirect(url_for("web.login"))
    auth.clear_session_cookie(resp)
    return resp


def _form_data():
    return {k: request.form.get(k, "") for k in ("name", "sku", "quantity", "location", "price", "notes")} | {
        "is_public": "is_public" in request.form}


@bp.route("/items/new", methods=["GET", "POST"])
@login_required
def item_new():
    if request.method == "GET":
        return render_template("item_form.html", item=None, form={}, errors={})
    form = _form_data()
    clean, errors = items.validate(form)
    if errors:
        return render_template("item_form.html", item=None, form=form, errors=errors), 400
    new_id = items.create_item(g.user["id"], clean)
    return redirect(url_for("web.item_detail", item_id=new_id))


@bp.get("/items/<int:item_id>")
def item_detail(item_id):
    return render_template("item_detail.html", item=load_item_for_read(item_id))


@bp.route("/items/<int:item_id>/edit", methods=["GET", "POST"])
def item_edit(item_id):
    item = load_item_for_write(item_id)
    if request.method == "GET":
        form = {"name": item["name"], "sku": item["sku"], "quantity": item["quantity"], "location": item["location"],
                "price": f"{item['price_cents'] / 100:.2f}", "notes": item["notes"], "is_public": bool(item["is_public"])}
        return render_template("item_form.html", item=item, form=form, errors={})
    form = _form_data()
    clean, errors = items.validate(form)
    if errors:
        return render_template("item_form.html", item=item, form=form, errors=errors), 400
    items.update_item(item["id"], clean)
    return redirect(url_for("web.item_detail", item_id=item["id"]))


@bp.post("/items/<int:item_id>/delete")
def item_delete(item_id):
    item = load_item_for_write(item_id)
    items.delete_item(item["id"])
    log_event("item_deleted", user_id=g.user["id"], username=g.user["username"], ip=auth.get_client_ip(),
              details=f"item_id={item['id']} owner={item['owner']}")
    return redirect(url_for("web.index"))


@bp.get("/admin/users")
@admin_required
def admin_users():
    rows = get_db().execute(
        "SELECT u.id, u.username, u.role, u.created_at, (SELECT COUNT(*) FROM items i WHERE i.owner_id = u.id) AS item_count"
        " FROM users u ORDER BY u.id").fetchall()
    return render_template("admin_users.html", users=rows)


@bp.get("/admin/security-log")
@admin_required
def admin_security_log():
    rows = get_db().execute("SELECT * FROM security_events ORDER BY id DESC LIMIT 200").fetchall()
    return render_template("admin_log.html", events=rows)
