from sqlalchemy.future import select
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession
import pyotp
import qrcode
import base64
import io

###############################################
#                                             #
#              LOCAL MODULES IMPORT           #
#                                             #
###############################################

from core.settings import settings
from db.db import get_async_db
from schemas.v1.standard_schema import standard_success_response
from schemas.v1.auth_schema import (
    LoginRequest, LoginResponse,
    CreateUserRequest, CreateUserResponse,
    SignupRequest, SignupResponse,
    UpdateUserRequest, UpdateUserResponse,
    RefreshAccessTokenRequest, RefreshAccessTokenResponse,
    DeleteUserRequest, GetUsersResponse, ApplicationUser,
    TwoFASetupResponse, TwoFACodeRequest, TwoFAEnableResponse,
    TwoFAVerifyRequest, TwoFADisableRequest,
)
from auth.crypto import hash_password, verify_password
from models.user_model import Users
from auth.jwt_auth import (create_access_token, create_refresh_token, verify_token,
                           verify_superadmin_token, verify_admin_token,
                           verify_refresh_token, VALID_ROLES)
from auth.two_factor import check_code, read_challenge_token, create_challenge_token
from utils.rate_limit import SlidingWindowLimiter, client_ip, enforce
from utils.password_policy import validate_password
from utils.audit import audit
from auth import rbac   # v9.3 organizations / roles
from auth import login_captcha   # v9.6.3 sign-in CAPTCHA
from pydantic import BaseModel, Field
from typing import Optional

import hashlib
import hmac
import os
import secrets
from datetime import datetime, timedelta, timezone
from sqlalchemy import delete
import notifier   # v9.21.1: the system mail account (GMAIL_* / Outlook in .env) sends the reset code
from models.password_reset_model import (
    PasswordResets, RESET_TTL_MINUTES, RESET_MAX_ATTEMPTS, RESET_CODE_DIGITS,
)


auth_router = APIRouter()

# Separate budgets per IP and per account so one attacker cannot lock a user
# out by hammering their email from many addresses, and one IP cannot spray.
_ip_limiter = SlidingWindowLimiter(settings.login_rate_limit_attempts * 3,
                                   settings.login_rate_limit_window_seconds)
_account_limiter = SlidingWindowLimiter(settings.login_rate_limit_attempts,
                                        settings.login_rate_limit_window_seconds)

_captcha_limiter = SlidingWindowLimiter(60, 60)          # v9.6.3: CAPTCHA pictures per address per minute
_INVALID_CREDENTIALS = "Invalid email or password"

# v9.21.1: password-reset budgets, kept apart from the login budgets so a reset flood
# cannot lock people out of signing in, and vice versa.
_reset_ip_limiter = SlidingWindowLimiter(10, 900)        # reset requests per IP / 15 min
_reset_email_limiter = SlidingWindowLimiter(5, 900)      # reset requests per address / 15 min
_RESET_SENT_MESSAGE = "If that email address has an account, a verification code is on its way."
_RESET_BAD_CODE = "That code is not right or has expired. Ask for a new one."


def _token_pair(user: Users) -> tuple[str, str]:
    token_data = {"id": user.id, "email": user.email, "role": user.role, "org": user.org_id}   # v9.3: org claim
    return create_access_token(token_data), create_refresh_token(token_data)


def _public_user(u: Users) -> ApplicationUser:
    return ApplicationUser(id=u.id, name=u.name, email=u.email, role=u.role,
                           two_fa_enabled=bool(u.two_fa_enabled),
                           is_active=u.is_active if u.is_active is not None else True)


def _norm_email(email: str) -> str:
    return (email or "").strip().lower()


async def _sync_scope_role(db: AsyncSession, user_id: int, legacy_role: str) -> None:
    """v9.3: a pre-9.3 role set through /create-user or /update-user maps to its built-in role
    (super_admin → Super admin, admin → Org admin, analyst → Security analyst, view_only → Read-only)."""
    from models.rbac_model import Roles, UserScopes
    key = rbac.LEGACY_ROLE_MAP.get(legacy_role, "read_only")
    role = (await db.execute(select(Roles).where(Roles.builtin_key == key))).scalars().first()
    s = (await db.execute(select(UserScopes).where(UserScopes.user_id == user_id))).scalars().first()
    if s is None:
        s = UserScopes(user_id=user_id, scope_kind="all", scope_ids=[])
        db.add(s)
    s.role_id = role.id if role else None
    rbac.invalidate()


# ─────────────────────────────────────────────────────────────────────────────
# Login / tokens
# ─────────────────────────────────────────────────────────────────────────────

@auth_router.post("/login", response_model=standard_success_response[LoginResponse], status_code=200)
async def login(req: LoginRequest, request: Request, db: AsyncSession = Depends(get_async_db)):
    """Issues an access/refresh JWT pair after checking the email and password; when 2FA is enabled it returns a challenge_token instead of tokens. Rate-limited per IP and per account (429), writes an audit entry, and raises 401 on bad credentials or 403 for a disabled account. v9.6.3: when the sign-in CAPTCHA is on for this address (GET /login-captcha says so) the request must carry captcha_token + captcha_answer (built-in picture) or captcha_response (provider widget); a missing or wrong one raises 428 with what to do, before the password is checked."""
    email = _norm_email(req.email)
    ip = client_ip(request)
    enforce(_ip_limiter, ip)
    enforce(_account_limiter, email)

    # v9.6.3: the CAPTCHA, when this installation asks for one, comes before the password is looked at
    refuse = await login_captcha.check(db, ip, req.captcha_token, req.captcha_answer, req.captcha_response)
    if refuse:
        _ip_limiter.hit(ip)
        await audit(db, request, action="auth.login", outcome="failure", target_type="user", target_id=email,
                    detail={"reason": "captcha"})
        raise HTTPException(status_code=428, detail=refuse)

    result = await db.execute(select(Users).where(Users.email == email))
    user = result.scalars().first()

    # Same message and roughly the same timing whether or not the email exists.
    if not user or not verify_password(req.password, user.password):
        _ip_limiter.hit(ip)
        _account_limiter.hit(email)
        login_captcha.failed(ip)
        await audit(db, request, action="auth.login", outcome="failure",
                    target_type="user", target_id=email)
        raise HTTPException(status_code=401, detail=_INVALID_CREDENTIALS)

    if user.is_active is False:
        await audit(db, request, action="auth.login", outcome="failure",
                    target_type="user", target_id=email, detail={"reason": "disabled"})
        raise HTTPException(status_code=403, detail="Account is disabled")

    _account_limiter.reset(email)
    login_captcha.succeeded(ip)

    if user.two_fa_enabled:
        challenge_token = create_challenge_token(user.email)
        response = LoginResponse(access_token=None, refresh_token=None,
                                 two_fa_enabled=True, challenge_token=challenge_token)
        return standard_success_response(data=response, message="Enter your authentication code")

    access_token, refresh_token = _token_pair(user)
    await audit(db, request, action="auth.login", actor={"id": user.id, "email": user.email, "role": user.role})
    response = LoginResponse(access_token=access_token, refresh_token=refresh_token,
                             two_fa_enabled=False, challenge_token=None)
    return standard_success_response(data=response, message="Logged in successfully")


@auth_router.get("/login-captcha")
async def login_captcha_challenge(request: Request, db: AsyncSession = Depends(get_async_db)):
    """What the login page must show for this client right now (public, rate-limited per IP):
    `required` false when no CAPTCHA is asked; otherwise the built-in picture (`picture` as a
    data: URI and its signed `token`, valid 3 minutes, usable once) or the provider's widget
    (`provider`, `site_key`, `script`, `widget_class`, `field`). Each call makes a new picture."""
    ip = client_ip(request)
    enforce(_captcha_limiter, ip)
    _captcha_limiter.hit(ip)
    return standard_success_response(data=await login_captcha.challenge(db, ip), message="sign-in CAPTCHA")


class CaptchaSettingsIn(BaseModel):
    mode: str = Field(description="off | always | after_failures")
    after: int = Field(3, ge=1, le=20, description="failed sign-ins from one address in 15 minutes before the CAPTCHA is asked")
    provider: str = Field("builtin", description="builtin | turnstile | hcaptcha | recaptcha")
    site_key: Optional[str] = Field(None, max_length=200)
    secret: Optional[str] = Field(None, max_length=400, description="the provider's secret key; leave empty to keep the stored one")


@auth_router.get("/login-captcha/settings")
async def captcha_settings_get(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_admin_token)):
    """The sign-in CAPTCHA setting of this installation (admin): mode, the failure threshold,
    the provider and its site key, and `has_secret` — the provider's secret key itself is never
    returned. Also lists the modes and providers to choose from."""
    return standard_success_response(data=await login_captcha.settings_view(db), message="sign-in CAPTCHA settings")


@auth_router.put("/login-captcha/settings")
async def captcha_settings_put(body: CaptchaSettingsIn, request: Request, db: AsyncSession = Depends(get_async_db),
                               user: dict = Depends(verify_admin_token)):
    """Changes the sign-in CAPTCHA (admin): off, always, or after N failed sign-ins from one
    address; the built-in RADIS picture or Turnstile / hCaptcha / reCAPTCHA v2 with this
    installation's keys (the secret key is stored encrypted and kept when the field is left
    empty). Raises 400 for an unknown mode or provider, a threshold outside 1-20, or a provider
    without its site key or secret key. Audited (never the secret)."""
    out = await login_captcha.save(db, body.mode, body.after, body.provider, body.site_key, body.secret, user.get("email") or user.get("sub"))
    await audit(db, request, action="auth.captcha.settings", actor=user, target_type="settings", target_id="login-captcha",
                detail={"mode": out["mode"], "after": out["after"], "provider": out["provider"], "secret_changed": bool(body.secret)})
    return standard_success_response(data=out, message="sign-in CAPTCHA saved")


@auth_router.post("/signup", response_model=standard_success_response[SignupResponse], status_code=201)
async def signup(req: SignupRequest, request: Request, db: AsyncSession = Depends(get_async_db)):
    """Bootstraps the first super_admin. Closed once any user exists."""
    any_user = await db.execute(select(Users.id).limit(1))
    if any_user.scalars().first() is not None:
        raise HTTPException(status_code=403,
                            detail="Signup is closed. Ask a super admin to create your account.")

    email = _norm_email(req.email)
    validate_password(req.password, email=email)

    new_user = Users(name=req.name, email=email, password=hash_password(req.password), role="super_admin")
    db.add(new_user)
    await db.commit()
    await db.refresh(new_user)

    access_token, refresh_token = _token_pair(new_user)
    await audit(db, request, action="auth.signup", actor={"id": new_user.id, "email": email, "role": "super_admin"},
                target_type="user", target_id=email)
    return standard_success_response(data=SignupResponse(access_token=access_token, refresh_token=refresh_token),
                                     message="Signed up successfully")


@auth_router.post("/refresh-access-token", response_model=standard_success_response[RefreshAccessTokenResponse], status_code=200)
async def refresh_access_token(req: RefreshAccessTokenRequest, db: AsyncSession = Depends(get_async_db)):
    """Validates a refresh token, re-reads the user, and returns a fresh access token carrying the current role. Raises 401 when the token is invalid or the account no longer exists or is disabled."""
    payload = verify_refresh_token(req.refresh_token)

    # Re-read the user so a disabled account or changed role takes effect
    # at the next refresh instead of at token expiry.
    user = (await db.execute(select(Users).where(Users.id == payload["id"]))).scalars().first()
    if not user or user.is_active is False:
        raise HTTPException(status_code=401, detail="Account unavailable")

    access_token = create_access_token({"id": user.id, "email": user.email, "role": user.role, "org": user.org_id})
    return standard_success_response(data=RefreshAccessTokenResponse(access_token=access_token),
                                     message="New access token generated successfully")


# ─────────────────────────────────────────────────────────────────────────────
# Self-service password reset (v9.21.1) - public, no token
#
# forgot-password → emails a one-time 6-digit code (only its hash is stored);
# verify-code     → checks the code without consuming it (lets the UI advance);
# reset-password  → checks the code again, applies the password policy, sets the
#                   new password and burns the code.
# The flow never reveals whether an address has an account, the code is short-lived,
# single-use and attempt-limited, and every step is rate-limited and audited.
# ─────────────────────────────────────────────────────────────────────────────

class ForgotPasswordRequest(BaseModel):
    email: str = Field(..., max_length=300)


class VerifyCodeRequest(BaseModel):
    email: str = Field(..., max_length=300)
    code: str = Field(..., min_length=RESET_CODE_DIGITS, max_length=RESET_CODE_DIGITS)


class ResetPasswordRequest(BaseModel):
    email: str = Field(..., max_length=300)
    code: str = Field(..., min_length=RESET_CODE_DIGITS, max_length=RESET_CODE_DIGITS)
    newPassword: str = Field(..., min_length=1, max_length=128)


def _reset_mail(code: str) -> tuple[str, str, str]:
    subject = f"Your {settings.app_name} password reset code"
    body = (f"Someone asked to reset the password for this {settings.app_name} account.\n\n"
            f"Your verification code is: {code}\n\n"
            f"It is valid for {RESET_TTL_MINUTES} minutes and can be used once. Enter it on the "
            f"password-reset page to choose a new password.\n\n"
            f"If you did not ask for this, you can ignore this email - your password has not changed.\n")
    import mailbrand
    html = mailbrand.html_email(
        title="Reset your password",
        intro=f"Someone asked to reset the password for this {settings.app_name} account. Enter the code below on the password-reset page to choose a new password.",
        code=code,
        details=[f"The code is valid for {RESET_TTL_MINUTES} minutes and can be used once."],
        note="If you did not ask for this, you can ignore this email — your password has not been changed.",
        footer=mailbrand.operator())
    return (subject, body, html)


def _hide_unknown() -> bool:
    """RESET_HIDE_UNKNOWN_EMAIL=true: answer the same way for an unknown address (the behaviour before 9.25.1)."""
    return (os.getenv("RESET_HIDE_UNKNOWN_EMAIL") or "").strip().lower() in ("1", "true", "yes", "on")


async def _send_reset_mail(to: str, code: str) -> Optional[str]:
    """Sends the code. None when sent; else the reason (written to the audit log; the page gets a plain sentence).
    A customer's RADIS (SaaS mode) holds no mail account: it asks the operator's server to send the mail."""
    subject, body, html = _reset_mail(code)
    try:
        if settings.is_tenant:
            import httpx
            key = hmac.new(settings.jwt_secret_key.encode(), b"reset-mail", hashlib.sha256).hexdigest()
            async with httpx.AsyncClient(timeout=30, trust_env=False) as c:
                r = await c.post(f"{(settings.tenant_control_url or 'http://127.0.0.1:8000').rstrip('/')}/api/v1/saas/internal/reset-mail",
                                 json={"slug": settings.tenant_slug, "key": key, "to": to, "code": code})
            if r.status_code != 200:
                return f"the operator's server answered {r.status_code}: {r.text[:200]}"
            return (r.json().get("data") or {}).get("error")
        import system_mail
        err = await system_mail.send(to, subject, body, html)  # v9.25.2/9.38.6: .env accounts, then console senders; branded HTML
        return ("no system mail account configured - " + err) if err == system_mail.NO_ACCOUNT else err
    except Exception as e:  # noqa: BLE001
        return f"{type(e).__name__}: {str(e)[:200]}"


async def _latest_live_reset(db: AsyncSession, email: str) -> Optional[PasswordResets]:
    """The newest code for this address that is unused, unexpired and still has tries left."""
    now = datetime.now(timezone.utc)
    rows = (await db.execute(select(PasswordResets).where(PasswordResets.email == email)
                             .order_by(PasswordResets.id.desc()))).scalars().all()
    for r in rows:
        exp = r.expires_at if r.expires_at.tzinfo else r.expires_at.replace(tzinfo=timezone.utc)
        if r.used_at is None and r.attempts < RESET_MAX_ATTEMPTS and exp > now:
            return r
    return None


async def _reset_target(db: AsyncSession, email: str):
    """Who this address is: ("user", Users), ("trial", SaasAccounts) for a trial account that has no RADIS yet (SaaS
    mode), ("disabled", None), ("unverified", None), ("creating", None) or ("none", None)."""
    user = (await db.execute(select(Users).where(Users.email == email))).scalars().first()
    if user:
        return ("user", user) if user.is_active is not False else ("disabled", None)
    if settings.is_saas:
        from models.saas_model import SaasAccounts
        a = (await db.execute(select(SaasAccounts).where(SaasAccounts.email == email))).scalars().first()
        if a is not None and a.status == "pending_verify":
            return "unverified", None
        if a is not None and a.status == "provisioning":
            return "creating", None
        if a is not None and a.status in ("onboarding", "failed"):
            return "trial", a
    return "none", None


_RESET_REFUSALS = {
    "none": (404, "No RADIS account uses this email address. Check the spelling, or ask your administrator for an account."),
    "disabled": (403, "This account is switched off. Ask your administrator to switch it on again."),
    "unverified": (409, "This trial account is not verified yet. Open the link in the verification email, or sign up again with the same address to get a new link."),
    "creating": (409, "The RADIS of this account is being created right now. Try again in a minute."),
}


@auth_router.post("/forgot-password", response_model=standard_success_response, status_code=200)
async def forgot_password(req: ForgotPasswordRequest, request: Request, db: AsyncSession = Depends(get_async_db)):
    """Starts a password reset. v9.25.1: first checks that the address has an account, then emails a one-time 6-digit code to it and answers 200 {sent: true, expires_minutes}. 404 when no account uses the address, 403 when the account is switched off, 409 for a trial account that is not verified yet or whose RADIS is being created, 503 when the code could not be sent (no mail account on the server, or the mail server refused) - the code is then withdrawn, so the page never says "sent" for a mail that did not go. Only the code's hash is stored; the code is valid for 15 minutes, single-use and attempt-limited. Rate-limited per IP and per address (429). With RESET_HIDE_UNKNOWN_EMAIL=true an unknown or switched-off address gets the same 200 answer as a known one (nothing is sent)."""
    email = _norm_email(req.email)
    ip = client_ip(request)
    enforce(_reset_ip_limiter, ip)
    enforce(_reset_email_limiter, email)
    _reset_ip_limiter.hit(ip)
    _reset_email_limiter.hit(email)

    kind, _who = await _reset_target(db, email)
    if kind not in ("user", "trial"):
        await audit(db, request, action="auth.password.reset_requested", outcome="failure",
                    target_type="user", target_id=email, detail={"refused": kind})
        if _hide_unknown() and kind in ("none", "disabled"):
            return standard_success_response(data={"sent": True, "expires_minutes": RESET_TTL_MINUTES}, message=_RESET_SENT_MESSAGE)
        status, why = _RESET_REFUSALS[kind]
        raise HTTPException(status_code=status, detail=why)

    # Retire any earlier live codes for this address, then issue a fresh one.
    await db.execute(delete(PasswordResets).where(PasswordResets.email == email, PasswordResets.used_at.is_(None)))
    code = "".join(secrets.choice("0123456789") for _ in range(RESET_CODE_DIGITS))
    row = PasswordResets(email=email, code_hash=hash_password(code),
                         expires_at=datetime.now(timezone.utc) + timedelta(minutes=RESET_TTL_MINUTES), ip=ip[:64])
    db.add(row)
    await db.commit()
    err = await _send_reset_mail(email, code)
    if err:
        await db.execute(delete(PasswordResets).where(PasswordResets.id == row.id))   # a code nobody received is no code
        await db.commit()
    await audit(db, request, action="auth.password.reset_requested", outcome="failure" if err else "success",
                target_type="user", target_id=email, detail={"mail_error": err} if err else None)
    if err:
        print(f"[auth] password reset code for {email} was NOT sent: {err}")
        raise HTTPException(status_code=503, detail="The verification code could not be sent: "
                            + ("this RADIS has no mail account set up." if "no system mail account" in err else "the mail server did not accept the message.")
                            + " Ask your administrator - the reason is in the audit log.")
    return standard_success_response(data={"sent": True, "expires_minutes": RESET_TTL_MINUTES},
                                     message=f"A {RESET_CODE_DIGITS}-digit code is on its way to {email}.")


@auth_router.post("/verify-code", response_model=standard_success_response, status_code=200)
async def verify_code(req: VerifyCodeRequest, request: Request, db: AsyncSession = Depends(get_async_db)):
    """Checks a reset code without consuming it, so the UI can move to the new-password step. Raises 400 when the code is wrong, expired, already used or out of tries; a wrong code counts against the attempt limit. Rate-limited per IP (429). v9.21.1."""
    email = _norm_email(req.email)
    ip = client_ip(request)
    enforce(_reset_ip_limiter, ip)
    _reset_ip_limiter.hit(ip)

    r = await _latest_live_reset(db, email)
    if not r or not verify_password(req.code, r.code_hash):
        if r is not None:
            r.attempts = (r.attempts or 0) + 1
            await db.commit()
        raise HTTPException(status_code=400, detail=_RESET_BAD_CODE)
    return standard_success_response(data={"verified": True}, message="Code verified.")


@auth_router.post("/reset-password", response_model=standard_success_response, status_code=200)
async def reset_password(req: ResetPasswordRequest, request: Request, db: AsyncSession = Depends(get_async_db)):
    """Completes a password reset: re-checks the code, enforces the password policy and sets the new password, then burns the code. v9.25.1: for a trial account that has no RADIS yet (SaaS mode) it sets the trial password (12 characters or more) and answers {reset, trial_setup: true}. Raises 400 for a wrong, expired or used code (a wrong code counts against the attempt limit) and 422 for a password that fails the policy. Writes an auth.password.reset audit entry. Rate-limited per IP (429). v9.21.1."""
    email = _norm_email(req.email)
    ip = client_ip(request)
    enforce(_reset_ip_limiter, ip)
    _reset_ip_limiter.hit(ip)

    r = await _latest_live_reset(db, email)
    if not r or not verify_password(req.code, r.code_hash):
        if r is not None:
            r.attempts = (r.attempts or 0) + 1
            await db.commit()
        raise HTTPException(status_code=400, detail=_RESET_BAD_CODE)

    kind, who = await _reset_target(db, email)
    if kind == "trial":
        from saas import core as saas_core
        why = saas_core.password_problem(req.newPassword)        # the rule of the trial pages: 12 characters or more
        if why:
            raise HTTPException(status_code=422, detail=why)
        who.password_hash = hash_password(req.newPassword)
        r.used_at = datetime.now(timezone.utc)
        await saas_core.event(db, who.id, "password.reset", actor="customer")
        await db.execute(delete(PasswordResets).where(PasswordResets.email == email, PasswordResets.used_at.is_(None)))
        await db.commit()
        await audit(db, request, action="auth.password.reset", outcome="success", target_type="trial_account", target_id=email)
        return standard_success_response(data={"reset": True, "trial_setup": True}, message="Password reset. Sign in to continue setting up your trial.")

    validate_password(req.newPassword, email=email)   # raises 422 with the policy message

    user = who if kind == "user" else None
    if not user:
        # The address became unknown/disabled between steps: burn the code, say the same thing.
        r.used_at = datetime.now(timezone.utc)
        await db.commit()
        raise HTTPException(status_code=400, detail=_RESET_BAD_CODE)

    user.password = hash_password(req.newPassword)
    r.used_at = datetime.now(timezone.utc)
    # Any other outstanding codes for this address are now void.
    await db.execute(delete(PasswordResets).where(PasswordResets.email == email,
                                                  PasswordResets.used_at.is_(None)))
    await db.commit()
    await audit(db, request, action="auth.password.reset", outcome="success",
                target_type="user", target_id=email)
    return standard_success_response(data={"reset": True}, message="Password reset. You can sign in now.")


# ─────────────────────────────────────────────────────────────────────────────
# User management (super_admin)
# ─────────────────────────────────────────────────────────────────────────────

@auth_router.post("/create-user", response_model=standard_success_response[CreateUserResponse], status_code=201)
async def create_user(req: CreateUserRequest, request: Request, db: AsyncSession = Depends(get_async_db),
                      user: dict = Depends(verify_superadmin_token)):
    """Creates a user with the given name, email, role and password (super_admin only) and writes a user.create audit entry. Raises 422 for an unknown role or weak password and 409 if the email already exists."""
    email = _norm_email(req.email)
    if req.role not in VALID_ROLES:
        raise HTTPException(status_code=422, detail=f"role must be one of {', '.join(VALID_ROLES)}")
    validate_password(req.password, email=email)

    existing = (await db.execute(select(Users).where(Users.email == email))).scalars().first()
    if existing:
        raise HTTPException(status_code=409, detail="User already exists with this email")

    new_user = Users(name=req.name, email=email, password=hash_password(req.password), role=req.role)
    db.add(new_user)
    await db.flush()
    await _sync_scope_role(db, new_user.id, req.role)   # v9.3
    await db.commit()
    await db.refresh(new_user)

    await audit(db, request, action="user.create", actor=user, target_type="user",
                target_id=email, detail={"role": req.role})
    return standard_success_response(data=CreateUserResponse(name=new_user.name, email=new_user.email, role=new_user.role),
                                     message="User created successfully")


@auth_router.get("/get-users", response_model=standard_success_response[GetUsersResponse], status_code=200)
async def get_users(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_admin_token),
                    p: rbac.Principal = Depends(rbac.require("users"))):
    """Returns the users (id, name, email, role, 2FA and active flags) ordered by id. Requires an admin or super_admin token. v9.3: only the users of the caller's organization (super admins working across all organizations: every user); GET /rbac/users adds roles, scopes and organizations."""
    _q = select(Users).order_by(Users.id)
    if rbac.org_clause(p, Users.org_id) is not None:
        _q = _q.where(rbac.org_clause(p, Users.org_id))
    users = (await db.execute(_q)).scalars().all()
    return standard_success_response(data=GetUsersResponse(users=[_public_user(u) for u in users]),
                                     message="Users fetched successfully")


@auth_router.put("/update-user", response_model=standard_success_response[UpdateUserResponse], status_code=200)
async def update_user(req: UpdateUserRequest, request: Request, db: AsyncSession = Depends(get_async_db),
                      user: dict = Depends(verify_superadmin_token)):
    """Updates the name, password, role and/or is_active flag of the user identified by email (super_admin only) and writes a user.update audit entry. Raises 404 if the user is missing, 422 for a bad role or password, and 400 when demoting or disabling your own account."""
    email = _norm_email(req.email)
    existing = (await db.execute(select(Users).where(Users.email == email))).scalars().first()
    if not existing:
        raise HTTPException(status_code=404, detail="User not found with this email")

    changes = {}
    if req.password:
        validate_password(req.password, email=email)
        existing.password = hash_password(req.password)
        changes["password"] = "rotated"
    if req.name:
        existing.name = req.name
        changes["name"] = req.name
    if req.role:
        if req.role not in VALID_ROLES:
            raise HTTPException(status_code=422, detail=f"role must be one of {', '.join(VALID_ROLES)}")
        if existing.id == user["id"] and req.role != "super_admin":
            raise HTTPException(status_code=400, detail="You cannot demote your own account")
        existing.role = req.role
        changes["role"] = req.role
        await _sync_scope_role(db, existing.id, req.role)   # v9.3: the user's RBAC role follows
    if req.is_active is not None:
        if existing.id == user["id"] and not req.is_active:
            raise HTTPException(status_code=400, detail="You cannot disable your own account")
        existing.is_active = req.is_active
        changes["is_active"] = req.is_active

    await db.commit()
    await db.refresh(existing)
    await audit(db, request, action="user.update", actor=user, target_type="user",
                target_id=email, detail=changes)
    return standard_success_response(data=UpdateUserResponse(name=existing.name, email=existing.email, role=existing.role),
                                     message="User updated successfully")


@auth_router.delete("/delete-user", status_code=204)
async def delete_user(req: DeleteUserRequest, request: Request, db: AsyncSession = Depends(get_async_db),
                      user: dict = Depends(verify_superadmin_token)):
    """Deletes the user identified by email (super_admin only), writes a user.delete audit entry and returns 204. Raises 404 if the user is missing and 400 when attempting to delete your own account."""
    email = _norm_email(req.email)
    existing = (await db.execute(select(Users).where(Users.email == email))).scalars().first()
    if not existing:
        raise HTTPException(status_code=404, detail="User not found with this email")
    if existing.id == user["id"]:
        raise HTTPException(status_code=400, detail="You cannot delete your own account")
    from models.rbac_model import UserScopes   # v9.3
    await db.execute(UserScopes.__table__.delete().where(UserScopes.user_id == existing.id))
    await db.delete(existing)
    await db.commit()
    await audit(db, request, action="user.delete", actor=user, target_type="user", target_id=email)
    return None


# ─────────────────────────────────────────────────────────────────────────────
# Two-factor
# ─────────────────────────────────────────────────────────────────────────────

@auth_router.post("/2fa/setup", response_model=standard_success_response[TwoFASetupResponse])
async def two_fa_setup(db: AsyncSession = Depends(get_async_db), user_claims: dict = Depends(verify_token)):
    """Generates and stores a new TOTP secret for the signed-in user and returns the secret, otpauth URI and a base64 QR-code PNG. Raises 404 if the user is missing and 409 if 2FA is already enabled."""
    user = (await db.execute(select(Users).where(Users.id == user_claims["id"]))).scalars().first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if user.two_fa_enabled:
        raise HTTPException(status_code=409, detail="2FA is already enabled")

    secret = pyotp.random_base32()
    user.two_fa_secret = secret
    await db.commit()

    uri = pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name=settings.app_name)
    buf = io.BytesIO()
    qrcode.make(uri).save(buf, format="PNG")
    qr_b64 = base64.b64encode(buf.getvalue()).decode()

    res = TwoFASetupResponse(secret=secret, otpauth_uri=uri, qr_code_png_base64=qr_b64)
    return standard_success_response(data=res, message="Scan the QR code, then confirm with a code")


@auth_router.post("/2fa/enable", response_model=standard_success_response[TwoFAEnableResponse])
async def two_fa_enable(req: TwoFACodeRequest, request: Request, db: AsyncSession = Depends(get_async_db),
                        user_claims: dict = Depends(verify_token)):
    """Turns on 2FA for the signed-in user after verifying a TOTP code against the stored secret and writes an auth.2fa.enable audit entry. Raises 400 if setup was not run, 409 if already enabled, and 401 for an invalid code."""
    user = (await db.execute(select(Users).where(Users.id == user_claims["id"]))).scalars().first()
    if not user or not user.two_fa_secret:
        raise HTTPException(status_code=400, detail="Run /2fa/setup first")
    if user.two_fa_enabled:
        raise HTTPException(status_code=409, detail="2FA is already enabled")
    if not check_code(user.two_fa_secret, req.code):
        raise HTTPException(status_code=401, detail="Invalid code")

    user.two_fa_enabled = True
    await db.commit()
    await audit(db, request, action="auth.2fa.enable", actor=user_claims, target_type="user", target_id=user.email)
    return standard_success_response(data=TwoFAEnableResponse(two_fa_enabled=True), message="2FA enabled successfully")


@auth_router.post("/login/2fa", response_model=standard_success_response)
async def login_two_fa(req: TwoFAVerifyRequest, request: Request, db: AsyncSession = Depends(get_async_db)):
    """Completes a 2FA login by checking the TOTP code against the user named in the challenge_token and returns an access/refresh token pair, writing an audit entry. Rate-limited (429); raises 401 for an invalid challenge or code and 403 for a disabled account."""
    ip = client_ip(request)
    enforce(_ip_limiter, ip)
    user_email = read_challenge_token(req.challenge_token)
    enforce(_account_limiter, user_email)

    user = (await db.execute(select(Users).where(Users.email == user_email))).scalars().first()
    if not user or not user.two_fa_enabled:
        raise HTTPException(status_code=401, detail="Invalid challenge")
    if user.is_active is False:
        raise HTTPException(status_code=403, detail="Account is disabled")

    if not check_code(user.two_fa_secret, req.code):
        _ip_limiter.hit(ip)
        _account_limiter.hit(user_email)
        await audit(db, request, action="auth.login.2fa", outcome="failure", target_type="user", target_id=user_email)
        raise HTTPException(status_code=401, detail="Invalid code")

    _account_limiter.reset(user_email)
    access_token, refresh_token = _token_pair(user)
    await audit(db, request, action="auth.login", actor={"id": user.id, "email": user.email, "role": user.role},
                detail={"mfa": True})
    return standard_success_response(data={"access_token": access_token, "refresh_token": refresh_token},
                                     message="2FA login successful")


@auth_router.post("/2fa/disable")
async def two_fa_disable(req: TwoFADisableRequest, request: Request, db: AsyncSession = Depends(get_async_db),
                         user_claims: dict = Depends(verify_token)):
    """Turns off 2FA for the signed-in user and clears the stored secret after verifying both the password and a current TOTP code, then writes an auth.2fa.disable audit entry. Raises 409 if 2FA is not enabled and 401 for a wrong password or code."""
    user = (await db.execute(select(Users).where(Users.id == user_claims["id"]))).scalars().first()
    if not user or not user.two_fa_enabled:
        raise HTTPException(status_code=409, detail="2FA is not enabled")

    # password AND a code: a stolen session alone must not be able to turn 2FA off
    if not verify_password(req.password, user.password):
        raise HTTPException(status_code=401, detail="Invalid password")
    if not check_code(user.two_fa_secret, req.code):
        raise HTTPException(status_code=401, detail="Invalid code")

    user.two_fa_enabled = False
    user.two_fa_secret = None
    await db.commit()
    await audit(db, request, action="auth.2fa.disable", actor=user_claims, target_type="user", target_id=user.email)
    return {"two_fa_enabled": False}
