"""Outbound email for public onboarding (verification + credential delivery).

Configured entirely through environment variables:

    SMTP_HOST          server hostname — when unset, mail is not sent and
                       links are written to the application log instead
                       (local development mode)
    SMTP_PORT          default 587
    SMTP_USER / SMTP_PASSWORD   optional login
    SMTP_FROM          sender address, default "incident-platform@localhost"
    SMTP_STARTTLS      "true" (default) upgrades with STARTTLS; "false" for
                       plain or implicit-TLS-relay setups
    PUBLIC_BASE_URL    externally reachable base URL used in links, e.g.
                       "https://incidents.example.com". Required in production.
    PUBLIC_MCP_URL     MCP endpoint shown to new applications. Defaults to
                       PUBLIC_BASE_URL + "/mcp" (one domain behind Caddy).

Nothing here logs message bodies: they can contain credential links.
"""

from __future__ import annotations

import os
import smtplib
from email.message import EmailMessage

from incident_platform_api.core.logger import logger


def smtp_configured() -> bool:
    return bool(os.getenv("SMTP_HOST", "").strip())


def send_email(to: str, subject: str, body: str) -> bool:
    """Send one plain-text email. Returns True when actually sent.

    Without SMTP configuration the mail is dropped and only metadata is
    logged — callers surface the link through the admin UI instead.
    """
    if not smtp_configured():
        logger.warning(
            "SMTP not configured; email not sent",
            extra={"to": to, "subject": subject},
        )
        return False
    message = EmailMessage()
    message["To"] = to
    message["From"] = os.getenv("SMTP_FROM", "incident-platform@localhost")
    message["Subject"] = subject
    message.set_content(body)
    host = os.getenv("SMTP_HOST", "").strip()
    port = int(os.getenv("SMTP_PORT", "587"))
    user = os.getenv("SMTP_USER", "").strip()
    password = os.getenv("SMTP_PASSWORD", "")
    use_starttls = os.getenv("SMTP_STARTTLS", "true").strip().lower() == "true"
    with smtplib.SMTP(host, port, timeout=15) as smtp:
        if use_starttls:
            smtp.starttls()
        if user:
            smtp.login(user, password)
        smtp.send_message(message)
    logger.info("Onboarding email sent", extra={"to": to, "subject": subject})
    return True


def public_base_url() -> str:
    """Externally reachable base URL for links in emails."""
    return (os.getenv("PUBLIC_BASE_URL") or "http://127.0.0.1:8000").rstrip("/")


def public_mcp_url() -> str:
    """MCP endpoint applications connect to.

    Behind the gateway the MCP server shares the public domain. Locally the
    operator API (8000) and the MCP server (8001) are separate ports, so a
    localhost base URL maps to the MCP port.
    """
    explicit = os.getenv("PUBLIC_MCP_URL", "").strip()
    if explicit:
        return explicit.rstrip("/")
    base = public_base_url()
    for local in ("http://127.0.0.1:8000", "http://localhost:8000"):
        if base == local:
            return local.replace(":8000", ":8001") + "/mcp"
    return f"{base}/mcp"
