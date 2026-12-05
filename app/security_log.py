"""Security event logging (Requirement 3): DB table + logs/security.log, written immediately."""
import logging
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path


from .db import get_db

logger = logging.getLogger("gnomes.security")


def configure_file_logging(path):
    for h in list(logger.handlers):
        logger.removeHandler(h)
        h.close()
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    handler = RotatingFileHandler(path, maxBytes=1_000_000, backupCount=3, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False


def log_event(event_type, *, user_id=None, username=None, ip=None, session_ref=None, details=""):
    """Insert a security event and commit immediately; also append to the log file."""
    db = get_db()
    db.execute(
        "INSERT INTO security_events (ts, event_type, user_id, username, ip_address, session_ref, details)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        (time.time(), event_type, user_id, username, ip, session_ref, details),
    )
    db.commit()
    logger.info(
        "event=%s user_id=%s username=%s ip=%s session=%s details=%s",
        event_type, user_id, username, ip, session_ref, details,
    )
