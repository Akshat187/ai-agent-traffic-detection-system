"""
Email Delivery Helper for Invitations and Password Resets.

Uses the Brevo HTTPS API when ``BREVO_API_KEY`` is configured (preferred:
some hosts, e.g. Railway Free/Trial/Hobby, block outbound SMTP ports
25/465/587/2525, so SMTP connects time out there), else SMTP when
``SMTP_HOST`` is configured; otherwise falls back safely without exposing
secrets in logs and supports an in-process sink for automated tests.
"""

from __future__ import annotations

import logging
import os
import smtplib
from email.message import EmailMessage
from typing import Any, Callable, Dict, Optional

import httpx

logger = logging.getLogger("sentineltrace.mailer")

_TEST_MAIL_SINK: Optional[Callable[[Dict[str, Any]], None]] = None


def set_test_mail_sink(sink: Optional[Callable[[Dict[str, Any]], None]]) -> None:
    """Registers (or clears) a test callback receiving outgoing email metadata."""
    global _TEST_MAIL_SINK
    _TEST_MAIL_SINK = sink


BREVO_API_URL = "https://api.brevo.com/v3/smtp/email"


def _brevo_api_key() -> str:
    return os.getenv("BREVO_API_KEY", "").strip().strip('"\'')


def is_brevo_configured() -> bool:
    return bool(_brevo_api_key())


def is_smtp_configured() -> bool:
    return bool(os.getenv("SMTP_HOST", "").strip())


def email_delivery_configured() -> bool:
    """True when verification mail can actually leave the process.

    A registered test sink counts for automated tests; production must
    configure Brevo/SMTP. The fallback logger never counts as delivery.
    """
    return (
        is_brevo_configured()
        or is_smtp_configured()
        or _TEST_MAIL_SINK is not None
    )


def _from_email() -> str:
    return (
        os.getenv("SMTP_FROM_EMAIL", "noreply@sentineltrace.local").strip()
        or "noreply@sentineltrace.local"
    )


def _send_via_brevo(
    *, to_email: str, subject: str, text_body: str,
    html_body: Optional[str],
) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        "sender": {
            "name": os.getenv("SMTP_FROM_NAME", "SentinelTrace").strip()
            or "SentinelTrace",
            "email": _from_email(),
        },
        "to": [{"email": to_email}],
        "subject": subject,
        "textContent": text_body,
    }
    if html_body:
        payload["htmlContent"] = html_body
    try:
        with httpx.Client(timeout=10.0, trust_env=False) as client:
            response = client.post(
                BREVO_API_URL,
                json=payload,
                headers={
                    "api-key": _brevo_api_key(),
                    "accept": "application/json",
                    "content-type": "application/json",
                },
            )
    except Exception as exc:
        logger.warning(
            "auth_email_brevo_failed to=%s err=%s", to_email,
            type(exc).__name__,
        )
        return {
            "delivered": False,
            "transport": "brevo_api_error",
            "error": type(exc).__name__,
        }
    if 200 <= response.status_code < 300:
        logger.info("auth_email_sent to=%s transport=brevo_api", to_email)
        return {"delivered": True, "transport": "brevo_api"}
    # Never log the response body or key; status alone is diagnosable
    # (401 bad key, 400 unverified sender/invalid payload, 429 quota).
    logger.warning(
        "auth_email_brevo_failed to=%s err=BrevoHTTP%s",
        to_email, response.status_code,
    )
    return {
        "delivered": False,
        "transport": "brevo_api_error",
        "error": f"BrevoHTTP{response.status_code}",
    }


def send_auth_email(
    *,
    to_email: str,
    subject: str,
    text_body: str,
    html_body: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Delivers a transactional auth email via Brevo HTTPS API / SMTP when
    configured, or notifies
    any registered test sink cleanly. Never logs raw tokens or URLs.
    """
    if _TEST_MAIL_SINK is not None:
        try:
            _TEST_MAIL_SINK(
                {
                    "to_email": to_email,
                    "subject": subject,
                    "text_body": text_body,
                    "html_body": html_body,
                    **(metadata or {}),
                }
            )
        except Exception as exc:
            logger.warning("test_mail_sink_failed err=%s", type(exc).__name__)

    if is_brevo_configured():
        return _send_via_brevo(
            to_email=to_email, subject=subject, text_body=text_body,
            html_body=html_body,
        )

    host = os.getenv("SMTP_HOST", "").strip()
    if not host:
        if _TEST_MAIL_SINK is not None:
            # Captured for tests, but not actually delivered; invite/reset
            # fallback semantics must remain unchanged when SMTP is unset.
            return {"delivered": False, "transport": "test_sink", "captured": True}
        logger.info("auth_email_fallback to=%s subject=%s", to_email, subject)
        return {"delivered": False, "transport": "fallback_link"}

    port_raw = os.getenv("SMTP_PORT", "587").strip()
    try:
        port = int(port_raw)
    except ValueError:
        port = 587

    username = os.getenv("SMTP_USERNAME", "").strip()
    password = os.getenv("SMTP_PASSWORD", "")
    from_email = _from_email()
    use_ssl = os.getenv("SMTP_USE_SSL", "false").strip().lower() in (
        "true",
        "1",
        "yes",
        "on",
    )
    use_tls = os.getenv("SMTP_USE_TLS", "true").strip().lower() in (
        "true",
        "1",
        "yes",
        "on",
    )

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = from_email
    msg["To"] = to_email
    msg.set_content(text_body)
    if html_body:
        msg.add_alternative(html_body, subtype="html")

    try:
        if use_ssl:
            with smtplib.SMTP_SSL(host, port, timeout=10.0) as server:
                if username:
                    server.login(username, password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=10.0) as server:
                if use_tls:
                    server.starttls()
                if username:
                    server.login(username, password)
                server.send_message(msg)
        logger.info("auth_email_sent to=%s transport=smtp", to_email)
        return {"delivered": True, "transport": "smtp"}
    except Exception as exc:
        logger.warning(
            "auth_email_smtp_failed to=%s err=%s", to_email, type(exc).__name__
        )
        return {
            "delivered": False,
            "transport": "smtp_error",
            "error": type(exc).__name__,
        }
