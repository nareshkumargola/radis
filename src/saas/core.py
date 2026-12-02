"""v9.17.0 - SaaS mode: the account rules (no I/O with processes here; see saas/runtime.py for the customer RADIS).

  sign up -> verify link -> password -> sign in -> payment details -> agreement -> RADIS created -> trial
  day 21: the customer confirms billing, sends a PO, or ends the trial.  last day: suspended unless confirmed.

Honest limits of 9.17.0: no payment gateway is connected. The payment step RECORDS the UPI ID and GSTIN and says so;
no mandate is created and no money moves until the gateway release.
"""
import hashlib
import json
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from core.settings import settings
from models.saas_model import RUNNING, SaasAccounts, SaasEvents, SaasSettings, SaasTokens
from utils.crypto import decrypt, encrypt

UTC = timezone.utc
VERIFY_HOURS = 24
SETPW_MINUTES = 30
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,}$")
GSTIN_RE = re.compile(r"^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]$")
UPI_RE = re.compile(r"^[\w.\-]{2,256}@[A-Za-z]{2,64}$")
RESERVED = {"api", "app", "t", "admin", "static", "saas", "default", "postgres", "template0", "template1", "radis", "sentinel"}

DEFAULT_AGREEMENT = (
    "[AGREEMENT TEXT NOT YET PROVIDED]\n\n"
    "This is a placeholder. The operator has not entered the agreement text. "
    "Administration -> Customer accounts -> Settings holds the text every new customer accepts.\n"
)

# v9.25.1: until the operator saves a text of their own, customers accept these standard trial terms, so the trial
# sign-up works on a new installation. {operator}, {days} are filled in when the text is shown.
STANDARD_VERSION = "standard-1"
STANDARD_AGREEMENT = (
    "RADIS TRIAL TERMS\n\n"
    "These terms are between {operator} (\"the Provider\") and the company named at sign-up (\"the Customer\"). "
    "They apply to the Customer's trial of RADIS.\n\n"
    "1. The trial. The Provider gives the Customer a RADIS installation of its own, with its own database, for "
    "{days} days from the day it is created. The trial is free of charge. Nothing is debited during the trial.\n\n"
    "2. After the trial. Before the trial ends the Provider asks the Customer whether it wants to continue. The "
    "service continues, and is charged, only when the Customer confirms this or sends a purchase order. Without "
    "that, the installation stops at the end of the trial.\n\n"
    "3. The Customer's data. The data the Customer and its agents send to RADIS belongs to the Customer. The "
    "Provider uses it only to run the service and to support the Customer. It is kept apart from the data of every "
    "other customer. When the account ends, the Customer's database is deleted.\n\n"
    "4. Acceptable use. The Customer installs agents only on systems it owns or is authorised to monitor, keeps its "
    "sign-in details safe, and does not use the service to break the law or to harm others.\n\n"
    "5. Confidentiality. Each side keeps the other's non-public information confidential and uses it only for "
    "this trial.\n\n"
    "6. No warranty during the trial. The trial is provided as it is, for evaluation. The Provider does not promise "
    "that it is free of faults or always available, and the Customer should not rely on it as its only security "
    "control during the trial. To the extent the law allows, the Provider is not liable for indirect or "
    "consequential loss arising from the trial.\n\n"
    "7. Ending the trial. Either side may end the trial at any time by telling the other in writing (email is "
    "enough). The Provider may suspend an account that breaks these terms.\n\n"
    "8. Law. These terms are governed by the laws of India. The courts at the place of the Provider's registered "
    "office have jurisdiction.\n\n"
    "By ticking the box and typing a name, the person accepting confirms that they are authorised to accept these "
    "terms for the Customer.\n"
)


def agreement(st) -> tuple[str, str, bool]:
    """(version, text, is_standard): the operator's own text when one is saved, else the standard trial terms."""
    if not (st.agreement_text or "").strip() or st.agreement_text == DEFAULT_AGREEMENT:
        return STANDARD_VERSION, STANDARD_AGREEMENT.format(operator=settings.saas_operator_name, days=settings.saas_trial_days), True
    return st.agreement_version, st.agreement_text, False


def now() -> datetime:
    return datetime.now(UTC)


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def slugify(company: str) -> str:
    """'Example Traders Pvt. Ltd.' -> 'example-traders-pvt-ltd' (letters, digits, '-'; at most 40; never empty)."""
    s = re.sub(r"[^a-z0-9]+", "-", (company or "").lower()).strip("-")[:40].strip("-")
    if not s or s in RESERVED or not s[0].isalnum():
        s = ("c-" + s).strip("-")
    return s or "company"


def db_name_for(slug: str) -> str:
    return ("radis_" + slug.replace("-", "_"))[:63]


def clean_signup(d: dict) -> tuple[dict, list[str]]:
    """The six fields, trimmed, with every problem in words."""
    out, bad = {}, []
    for key, label, most in (("first_name", "first name", 100), ("last_name", "last name", 100), ("phone", "contact number", 40),
                             ("email", "email", 255), ("designation", "designation", 120), ("company", "company name", 200)):
        v = re.sub(r"\s+", " ", str(d.get(key) or "")).strip()
        if not v:
            bad.append(f"{label} is missing")
        elif len(v) > most:
            bad.append(f"{label} is longer than {most} characters")
        out[key] = v
    if out["email"]:
        out["email"] = out["email"].lower()
        if not EMAIL_RE.match(out["email"]):
            bad.append("the email address does not look right")
    if out["phone"] and len(re.sub(r"\D", "", out["phone"])) < 10:
        bad.append("the contact number needs at least 10 digits")
    if out["phone"] and not re.fullmatch(r"[0-9+()\-. ]+", out["phone"]):
        bad.append("the contact number may hold digits, spaces and + ( ) - . only")
    if out["company"] and not re.search(r"[A-Za-z0-9]", out["company"]):
        bad.append("the company name needs a letter or a digit")
    return out, bad


def password_problem(pw: str) -> Optional[str]:
    if len(pw or "") < 12:
        return "The password needs 12 characters or more."
    if len(pw) > 200:
        return "The password is longer than 200 characters."
    if pw.strip() != pw:
        return "The password must not start or end with a space."
    return None


def trial_day(a: SaasAccounts, at: Optional[datetime] = None) -> Optional[int]:
    """1 on the day the trial starts."""
    if not a.trial_start:
        return None
    return max(1, ((at or now()) - a.trial_start).days + 1)


def trial_view(a: SaasAccounts, at: Optional[datetime] = None) -> dict:
    at = at or now()
    total = settings.saas_trial_days + (a.extended_days or 0)
    left = None
    if a.trial_end:
        secs = (a.trial_end - at).total_seconds()
        left = 0 if secs <= 0 else int(-(-secs // 86400))          # whole days still to come, the running one counted
    day = trial_day(a, at)
    return {"status": a.status, "company": a.company, "day": min(day, total) if day else None, "days_total": total, "days_left": left,
            "trial_start": a.trial_start.isoformat() if a.trial_start else None, "trial_end": a.trial_end.isoformat() if a.trial_end else None,
            "confirm_due": bool(a.status == "trial" and day and day >= settings.saas_confirm_day and not a.confirm_choice),
            "confirm_day": settings.saas_confirm_day, "confirm_choice": a.confirm_choice,
            "confirm_at": a.confirm_at.isoformat() if a.confirm_at else None,
            "paid_until": a.paid_until.isoformat() if a.paid_until else None}


# ── secrets of a customer RADIS ──────────────────────────────────────────────
def new_secrets() -> dict:
    from cryptography.fernet import Fernet
    return {"jwt": secrets.token_urlsafe(48), "cred": Fernet.generate_key().decode(), "mqtt_server": secrets.token_urlsafe(24)}


def seal(d: dict) -> str:
    return encrypt(json.dumps(d))


def unseal(a: SaasAccounts) -> dict:
    return json.loads(decrypt(a.secrets_enc)) if a.secrets_enc else {}


def broker_admin_password(slot: int) -> str:
    """The admin password of slot N's broker. The broker container derives the same value from SAAS_MQTT_SECRET
    (src/infra/mosquitto/tenant-brokers.sh), so nothing has to be copied between the two."""
    secret = settings.saas_mqtt_secret or ""
    if len(secret) < 24:
        raise RuntimeError("SAAS_MQTT_SECRET is not set (setup writes it to .env)")
    return hashlib.sha256(f"{secret}:admin:{slot}".encode()).hexdigest()[:40]


# ── tokens ───────────────────────────────────────────────────────────────────
async def issue_token(db: AsyncSession, account_id: int, kind: str, life: timedelta) -> str:
    raw = secrets.token_urlsafe(32)
    db.add(SaasTokens(account_id=account_id, kind=kind, token_sha256=sha(raw), expires_at=now() + life))
    return raw


async def take_token(db: AsyncSession, raw: str, kind: str, use: bool = True) -> Optional[SaasAccounts]:
    """The account a link belongs to, or None when the link is unknown, used or too old. A link works once."""
    if not raw or len(raw) > 200:
        return None
    t = (await db.execute(select(SaasTokens).where(SaasTokens.token_sha256 == sha(raw), SaasTokens.kind == kind).with_for_update())).scalars().first()
    if t is None or t.used_at is not None or t.expires_at <= now():
        return None
    if use:
        t.used_at = now()
    return await db.get(SaasAccounts, t.account_id)


async def event(db: AsyncSession, account_id: int, action: str, actor: str = "system", **detail) -> None:
    db.add(SaasEvents(account_id=account_id, action=action, actor=actor, detail=detail or None))


async def get_settings_row(db: AsyncSession) -> SaasSettings:
    row = await db.get(SaasSettings, 1)
    if row is None:
        row = SaasSettings(id=1, agreement_text=DEFAULT_AGREEMENT, agreement_version="draft-1")
        db.add(row)
        await db.flush()
    return row


async def running_count(db: AsyncSession) -> int:
    return (await db.execute(select(func.count()).select_from(SaasAccounts).where(SaasAccounts.slot.is_not(None)))).scalar() or 0


async def free_slot(db: AsyncSession) -> Optional[int]:
    used = {r for (r,) in (await db.execute(select(SaasAccounts.slot).where(SaasAccounts.slot.is_not(None)))).all()}
    for n in range(1, settings.saas_max_accounts + 1):
        if n not in used:
            return n
    return None


async def unique_slug(db: AsyncSession, company: str) -> str:
    base = slugify(company)
    taken = {r for (r,) in (await db.execute(select(SaasAccounts.slug).where(SaasAccounts.slug.like(base + "%")))).all()}
    if base not in taken:
        return base
    for n in range(2, 1000):
        s = f"{base[:36]}-{n}"
        if s not in taken:
            return s
    return f"{base[:30]}-{secrets.token_hex(3)}"


def public_base() -> str:
    return (settings.public_base_url or "").rstrip("/")


# ── mail ─────────────────────────────────────────────────────────────────────
async def mail_ready(db=None) -> bool:
    """True when this server has an account to send with: one in .env or a Gmail / Outlook 365 sender saved in the console."""
    import system_mail
    return await system_mail.ready(db)


async def send_mail(to: str, subject: str, body: str, html: Optional[str] = None) -> Optional[str]:
    """None when sent; else the reason in words (the caller shows it - a mail that was not sent is never called sent).
    v9.25.2: every account is tried - .env first, then the console's Gmail / Outlook 365 senders.
    v9.38.6: `html`, when given, is sent as a branded HTML body with `body` as the plain-text fallback."""
    import system_mail
    return await system_mail.send(to, subject, body, html)


def verify_link(base: str, raw: str) -> str:
    return f"{base.rstrip('/')}/app/trial/verify?token={raw}"


def verify_mail(a: SaasAccounts, link: str) -> tuple[str, str, str]:
    subject = "Verify your email to start your RADIS trial"
    body = (f"Hello {a.first_name},\n\nplease confirm this address for the RADIS trial of {a.company}:\n\n{link}\n\n"
            f"The link works once and for {VERIFY_HOURS} hours. After that you choose a password and sign in.\n\n"
            f"If you did not ask for this, ignore this email.\n\n{settings.saas_operator_name}\n")
    import mailbrand
    html = mailbrand.html_email(
        title=f"Confirm your email, {a.first_name}",
        intro=f"Welcome to RADIS. Confirm this email address to start your free trial of RADIS for {a.company}.",
        cta_label="Confirm my email address", cta_url=link,
        details=[f"This link works once and is valid for {VERIFY_HOURS} hours.",
                 "After you confirm, you will choose a password and sign in.",
                 "Your trial RADIS comes with its own database — you are the super admin and add your own users and agents."],
        note="If you did not request this trial, you can safely ignore this email — no account is created until you confirm.",
        footer=settings.saas_operator_name)
    return (subject, body, html)


async def tell_operator(subject: str, body: str) -> None:
    if settings.saas_notify_email:
        await send_mail(settings.saas_notify_email, f"[RADIS accounts] {subject}", body)
