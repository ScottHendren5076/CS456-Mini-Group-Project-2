"""Gnomes Inventory Tracker - Flask application factory."""
from flask import Flask, g, jsonify, render_template, request

from . import auth, csrf, routes_api, routes_web
from .config import load_config
from .db import close_db, connect, init_schema
from .security_log import configure_file_logging


def create_app(overrides=None):
    app = Flask(__name__)
    app.config.update(load_config(overrides))
    # NOTE: Flask's signed-cookie `session` is intentionally never used. Authentication state is an
    # opaque random id in our own cookie, looked up in the SQLite `sessions` table.
    app.config["SECRET_KEY"] = "unused-flask-session-is-not-used-for-auth"

    conn = connect(app.config["DATABASE"])
    init_schema(conn)
    conn.close()
    configure_file_logging(app.config["SECURITY_LOG_FILE"])

    app.teardown_appcontext(close_db)
    app.before_request(auth.load_session)   # Requirements 1-3
    app.before_request(csrf.csrf_protect)   # CSRF
    app.after_request(auth.after_request)
    app.register_blueprint(routes_web.bp)
    app.register_blueprint(routes_api.bp)

    @app.context_processor
    def inject_user():
        return {"current_user": getattr(g, "user", None), "csrf_token": getattr(g, "csrf_token", None)}

    @app.after_request
    def security_headers(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; form-action 'self'")
        if request.endpoint != "static":
            resp.headers["Cache-Control"] = "no-store"
        return resp

    def error_response(code, title, default_msg):
        def handler(err):
            msg = getattr(err, "description", None) or default_msg
            if request.path.startswith("/api/"):
                resp = jsonify(error=title, message=msg)
                resp.status_code = code
            else:
                resp = app.make_response((render_template("error.html", code=code, title=title, message=msg), code))
            if code == 401:
                resp.headers["WWW-Authenticate"] = 'Cookie realm="gnomes-inventory"'
            return resp
        return handler

    app.register_error_handler(401, error_response(401, "Unauthorized", "Your session is missing, expired or invalid. Please log in again."))
    app.register_error_handler(403, error_response(403, "Forbidden", "You do not have permission to do that."))
    app.register_error_handler(404, error_response(404, "Not Found", "That page does not exist."))
    app.register_error_handler(405, error_response(405, "Method Not Allowed", "Method not allowed."))
    app.register_error_handler(413, error_response(413, "Payload Too Large", "Request body too large."))
    app.register_error_handler(415, error_response(415, "Unsupported Media Type", "Unsupported media type."))
    return app
