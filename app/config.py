"""Configuration. Everything is overridable through environment variables."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _env_bool(name, default=False):
    val = os.environ.get(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def load_config(overrides=None):
    cfg = {
        "DATABASE": str(Path(os.environ.get("GNOMES_DB", BASE_DIR / "data" / "inventory.db"))),
        "SECURITY_LOG_FILE": str(Path(os.environ.get("GNOMES_SECURITY_LOG", BASE_DIR / "logs" / "security.log"))),
        # Requirement 2: five minutes of inactivity.
        "INACTIVITY_SECONDS": int(os.environ.get("GNOMES_INACTIVITY_SECONDS", "300")),
        # Requirement 1: Secure flag is off for http://localhost, set GNOMES_COOKIE_SECURE=1 behind HTTPS.
        "COOKIE_SECURE": _env_bool("GNOMES_COOKIE_SECURE", False),
        "SESSION_COOKIE_NAME": "gnomes_sid",
        "LOGIN_CSRF_COOKIE_NAME": "gnomes_login_csrf",
        # DEMO ONLY (default off): lets curl pretend to come from another IP via the
        # X-Demo-Client-IP header so the IP-range check can be demonstrated on one machine.
        "ALLOW_DEMO_IP_HEADER": _env_bool("GNOMES_ALLOW_DEMO_IP_HEADER", False),
        "MAX_CONTENT_LENGTH": 64 * 1024,
    }
    if overrides:
        cfg.update(overrides)
    return cfg
