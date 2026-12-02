"""v9.25.2 - the mail this server sends on its own behalf: trial verification links, password-reset codes and the
operator's notices.

Which account is used, in this order - the first one that works sends the mail:
  1. SMTP_HOST ...            in .env (any SMTP server)
  2. GMAIL_USER + GMAIL_APP_PASSWORD   in .env
  3. OUTLOOK_USER + OUTLOOK_PASSWORD   in .env
  4. the sender accounts saved in the console (Alerts > Channels > Add Sender: Gmail and Outlook 365), oldest first

Before 9.25.2 only 1-3 were looked at, so a Gmail account added in the console never sent a verification link, and
one account that failed stopped everything. Now every account is tried, each failure is kept with its reason in
plain words, and nothing is called sent that was not.
"""
import asyncio
import os
import smtplib
import socket
import ssl
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formatdate, make_msgid
from typing import Optional

NO_ACCOUNT = ("This server has no mail account: add a Gmail or Outlook 365 sender in the console (Alerts > Channels > Add Sender), or set "
              "GMAIL_USER and GMAIL_APP_PASSWORD (or SMTP_HOST ...) in .env and run: docker compose up -d")
_FINAL = (smtplib.SMTPAuthenticationError, smtplib.SMTPRecipientsRefused, smtplib.SMTPSenderRefused, smtplib.SMTPDataError)


def env(name: str) -> str:
    """The value as the running server sees it, without the quotes and blanks an editor leaves around it."""
    v = (os.getenv(name) or "").strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        v = v[1:-1].strip()
    return v


def app_password(v: str) -> str:
    """Google shows an app password as four groups ("abcd efgh ijkl mnop"); the blanks are not part of it."""
    return "".join((v or "").split())


def env_accounts() -> list[dict]:
    out = []
    if env("SMTP_HOST") and (env("SMTP_FROM") or env("SMTP_USER")):
        out.append({"key": "env:smtp", "origin": "env", "kind": "smtp", "label": "SMTP_* in .env", "host": env("SMTP_HOST"),
                    "port": int(env("SMTP_PORT") or 587), "security": (env("SMTP_SECURITY") or "starttls").lower(),
                    "user": env("SMTP_USER"), "password": env("SMTP_PASSWORD"), "sender": env("SMTP_FROM") or env("SMTP_USER")})
    if env("GMAIL_USER") and env("GMAIL_APP_PASSWORD"):
        out.append({"key": "env:gmail", "origin": "env", "kind": "gmail", "label": "GMAIL_* in .env", "host": "smtp.gmail.com", "port": 587,
                    "security": "starttls", "user": env("GMAIL_USER"), "password": app_password(env("GMAIL_APP_PASSWORD")),
                    "sender": env("GMAIL_FROM") or env("GMAIL_USER")})
    if env("OUTLOOK_USER") and env("OUTLOOK_PASSWORD"):
        out.append({"key": "env:outlook", "origin": "env", "kind": "outlook", "label": "OUTLOOK_* in .env", "host": "smtp.office365.com", "port": 587,
                    "security": "starttls", "user": env("OUTLOOK_USER"), "password": env("OUTLOOK_PASSWORD"),
                    "sender": env("OUTLOOK_FROM") or env("OUTLOOK_USER")})
    return out


def env_notes() -> list[str]:
    """Half-filled settings, as the RUNNING server sees them - the usual reason a mail account "in .env" does nothing."""
    notes = []
    if env("GMAIL_USER") and not env("GMAIL_APP_PASSWORD"):
        notes.append("GMAIL_USER is set but GMAIL_APP_PASSWORD is empty in the running server.")
    if env("GMAIL_APP_PASSWORD") and not env("GMAIL_USER"):
        notes.append("GMAIL_APP_PASSWORD is set but GMAIL_USER is empty in the running server.")
    if env("GMAIL_USER") and "@" not in env("GMAIL_USER"):
        notes.append("GMAIL_USER must be the full address (name@gmail.com).")
    if env("GMAIL_APP_PASSWORD") and len(app_password(env("GMAIL_APP_PASSWORD"))) != 16:
        notes.append("GMAIL_APP_PASSWORD is not 16 characters long: it must be a Google app password, not the normal Gmail password.")
    if env("SMTP_HOST") and not (env("SMTP_FROM") or env("SMTP_USER")):
        notes.append("SMTP_HOST is set but neither SMTP_FROM nor SMTP_USER: the SMTP server is not used.")
    if env("OUTLOOK_USER") and not env("OUTLOOK_PASSWORD"):
        notes.append("OUTLOOK_USER is set but OUTLOOK_PASSWORD is empty in the running server.")
    return notes


async def console_accounts(db) -> list[dict]:
    """The Gmail and Outlook 365 senders saved in the console that are active and passed their sign-in check."""
    from sqlalchemy import select
    from models.channel_account_model import ChannelAccount
    from api.v1.channel_account_api import _decrypt
    rows = (await db.execute(select(ChannelAccount).where(ChannelAccount.is_active.is_(True), ChannelAccount.is_verified.is_(True),
                                                          ChannelAccount.channel_type.in_(("gmail", "outlook365"))).order_by(ChannelAccount.id))).scalars().all()
    out = []
    for r in rows:
        try:
            creds = _decrypt(r.credentials_enc)
        except Exception:  # noqa: BLE001 - a row this server cannot read is skipped, not fatal
            continue
        base = {"key": f"console:{r.id}", "origin": "console", "label": f"{r.label} (console sender)"}
        if r.channel_type == "gmail":
            out.append({**base, "kind": "gmail", "host": "smtp.gmail.com", "port": 587, "security": "starttls", "user": creds.get("email") or r.identifier,
                        "password": app_password(creds.get("password") or ""), "sender": creds.get("email") or r.identifier})
        else:
            out.append({**base, "kind": "outlook365", "creds": creds, "sender": creds.get("sender_email") or r.identifier})
    return out


async def accounts(db=None) -> list[dict]:
    out = env_accounts()
    try:
        if db is not None:
            out += await console_accounts(db)
        else:
            from db.db import get_async_session
            async with get_async_session() as s:
                out += await console_accounts(s)
    except Exception as e:  # noqa: BLE001 - the .env accounts still work when the table cannot be read
        print(f"[mail] console sender accounts could not be read: {type(e).__name__}: {e}")
    return out


def public(a: dict) -> dict:
    """What may be shown: never a password or a secret."""
    return {"key": a["key"], "origin": a["origin"], "kind": a["kind"], "label": a["label"], "sender": a.get("sender") or "",
            "server": f"{a['host']}:{a['port']}" if a.get("host") else "Microsoft Graph"}


async def ready(db=None) -> bool:
    return bool(await accounts(db))


def _smtp_once(a: dict, port: int, security: str, msg) -> None:
    ctx = ssl.create_default_context()
    s = smtplib.SMTP_SSL(a["host"], port, timeout=20, context=ctx) if security == "ssl" else smtplib.SMTP(a["host"], port, timeout=20)
    with s:
        if security == "starttls":
            s.starttls(context=ctx)
        if a.get("user"):
            s.login(a["user"], a.get("password") or "")
        s.send_message(msg)


def _smtp_send(a: dict, to: str, subject: str, body: str, html: Optional[str] = None) -> None:
    if html:
        msg = MIMEMultipart("alternative")       # plain + HTML; clients pick the best they render
        msg.attach(MIMEText(body, "plain", "utf-8"))
        msg.attach(MIMEText(html, "html", "utf-8"))
    else:
        msg = MIMEText(body, "plain", "utf-8")
    msg["Subject"], msg["From"], msg["To"] = subject, a["sender"], to
    msg["Date"], msg["Message-ID"] = formatdate(localtime=False), make_msgid(domain=(a["sender"].split("@")[-1] or "radis.local").strip("> "))
    try:
        _smtp_once(a, a["port"], a["security"], msg)
    except _FINAL:
        raise
    except Exception:  # noqa: BLE001
        # Gmail and Outlook also listen on 465 (TLS from the first byte): many networks that block 587 let it through
        if a["kind"] != "gmail" or a["port"] == 465:
            raise
        _smtp_once(a, 465, "ssl", msg)


async def send_with(a: dict, to: str, subject: str, body: str, html: Optional[str] = None) -> None:
    """One account, one mail. Raises with the mail server's own answer. `html`, when given, is sent as a branded
    HTML body with the plain `body` as the fallback."""
    if a["kind"] == "outlook365":
        import channel_providers as providers
        if html:
            await providers.send_outlook365_html(a["creds"], to, subject, html)
        else:
            await providers.send_outlook365(a["creds"], to, subject, body)
    else:
        await asyncio.to_thread(_smtp_send, a, to, subject, body, html)


def explain(e: Exception) -> str:
    """The failure in words an administrator can act on, followed by the mail server's own text."""
    raw = f"{type(e).__name__}: {str(e)[:220]}"
    if isinstance(e, smtplib.SMTPAuthenticationError):
        hint = ("The mail server refused the sign-in. For Gmail use a 16-character app password (Google Account > Security > "
                "2-Step Verification > App passwords), not the normal password, and the full address as the user.")
    elif isinstance(e, smtplib.SMTPRecipientsRefused):
        hint = "The mail server refused the recipient's address."
    elif isinstance(e, smtplib.SMTPSenderRefused):
        hint = "The mail server refused the From address: it must be the account's own address or an alias of it."
    elif isinstance(e, smtplib.SMTPDataError):
        hint = "The mail server refused the message itself (sending limit reached, or the content was rejected)."
    elif isinstance(e, socket.gaierror):
        hint = "The mail server's name could not be resolved: DNS does not work inside the RADIS container."
    elif isinstance(e, (TimeoutError, socket.timeout, ConnectionRefusedError, ConnectionResetError)) or (isinstance(e, OSError) and not isinstance(e, smtplib.SMTPException)):
        hint = ("This server could not reach the mail server: outgoing mail ports (587 and 465) are blocked by the cloud "
                "firewall or the network's egress rules.")
    elif isinstance(e, ssl.SSLError):
        hint = "The encrypted connection to the mail server failed (certificate or TLS problem)."
    else:
        hint = "The mail server did not accept the mail."
    return f"{hint} [{raw}]"


async def send(to: str, subject: str, body: str, html: Optional[str] = None, db=None) -> Optional[str]:
    """None when one of the accounts sent the mail; else why none did (every account tried, each with its reason).
    `html`, when given, is sent as a branded HTML body with the plain `body` as the fallback."""
    accs = await accounts(db)
    if not accs:
        return NO_ACCOUNT
    errors = []
    for a in accs:
        try:
            await send_with(a, to, subject, body, html)
            if errors:
                print(f"[mail] sent to {to} with {a['label']} after: {' | '.join(errors)}")
            return None
        except Exception as e:  # noqa: BLE001
            errors.append(f"{a['label']}: {explain(e)}")
    print(f"[mail] NOT sent to {to}: {' | '.join(errors)}")
    return "The mail was not sent. " + " | ".join(errors)


async def test(to: str, db=None) -> dict:
    """Sends one test mail with EVERY account, so each one's state is known: {accounts: [{..., ok, error}], notes}."""
    out = []
    for a in await accounts(db):
        row = public(a)
        try:
            await send_with(a, to, "RADIS test mail",
                            f"This is a test mail from RADIS, sent with: {a['label']} ({row['sender']}).\n\n"
                            "If you can read it, this account can send verification links and password-reset codes.\n")
            row.update(ok=True, error=None)
        except Exception as e:  # noqa: BLE001
            row.update(ok=False, error=explain(e))
        out.append(row)
    return {"accounts": out, "notes": env_notes()}
