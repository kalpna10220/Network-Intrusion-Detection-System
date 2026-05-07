"""
Utility functions for the Intrusion Detection System including email alerts.
"""

import logging
import smtplib
from email.mime.text import MIMEText

from config import ALERT_EMAIL, SMTP_PASSWORD, SMTP_PORT, SMTP_SERVER, SMTP_USERNAME


def setup_logging():
    """Set up logging configuration."""
    from config import LOG_FILE, LOG_FORMAT, LOG_LEVEL

    log_level = getattr(logging, LOG_LEVEL)
    logging.basicConfig(
        filename=LOG_FILE,
        level=log_level,
        format=LOG_FORMAT,
    )

    # Also log to console
    console = logging.StreamHandler()
    console.setLevel(log_level)
    formatter = logging.Formatter(LOG_FORMAT)
    console.setFormatter(formatter)
    logging.getLogger().addHandler(console)

    logging.info("Logging system initialized")


def send_alert(subject, message):
    """Send an alert via email."""
    try:
        msg = MIMEText(message)
        msg["Subject"] = f"IDS Alert: {subject}"
        msg["From"] = SMTP_USERNAME
        msg["To"] = ALERT_EMAIL

        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
            server.starttls()
            server.login(SMTP_USERNAME, SMTP_PASSWORD)
            server.sendmail(SMTP_USERNAME, ALERT_EMAIL, msg.as_string())

        logging.info(f"[ALERT SENT] {subject}")
        return True
    except Exception as e:
        logging.error(f"[ERROR] Failed to send alert: {e}")
        return False


def get_log_entries(count=50):
    """Get the most recent log entries for display in the UI."""
    try:
        from config import LOG_FILE

        with open(LOG_FILE, "r") as f:
            lines = f.readlines()
            return lines[-count:] if len(lines) > count else lines
    except Exception as e:
        logging.error(f"[ERROR] Failed to read log file: {e}")
        return ["Error reading log file"]


# alerting.py

import logging
import smtplib
from email.mime.text import MIMEText

from config import (
    ALERT_EMAIL,
    LOG_FILE,
    SMTP_PASSWORD,
    SMTP_PORT,
    SMTP_SERVER,
    SMTP_USERNAME,
)

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
)


def send_alert(subject, message):
    """Send alert via email and log it."""
    try:
        msg = MIMEText(message)
        msg["Subject"] = subject
        msg["From"] = SMTP_USERNAME
        msg["To"] = ALERT_EMAIL

        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
            server.starttls()
            server.login(SMTP_USERNAME, SMTP_PASSWORD)
            server.sendmail(SMTP_USERNAME, ALERT_EMAIL, msg.as_string())

        logging.info(f"[ALERT SENT] {subject}")
    except Exception as e:
        logging.error(f"[ERROR] Failed to send alert: {e}")
