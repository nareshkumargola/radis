"""v9.38.6 — branded HTML email: the Allatone/RADIS logo, a clean card, a call-to-action button and a footer.

Every transactional mail (trial verification, password reset, …) can be rendered to a nice HTML body with
`html_email(...)` while keeping its plain-text version for clients that do not render HTML. The logo is served by
the app's own static site at <PUBLIC_BASE_URL>/email-logo.png, so no attachment handling is needed.
"""
from __future__ import annotations

import html as _html
import os
from typing import Optional


def _base() -> str:
    return (os.getenv("PUBLIC_BASE_URL") or "").rstrip("/")


def operator() -> str:
    return os.getenv("SAAS_OPERATOR_NAME") or "Allatone Solutions Private Limited"


def _esc(s: str) -> str:
    return _html.escape(str(s), quote=True)


def html_email(*, title: str, intro: str, code: Optional[str] = None, cta_label: Optional[str] = None,
               cta_url: Optional[str] = None, details: Optional[list[str]] = None, note: Optional[str] = None,
               footer: Optional[str] = None) -> str:
    """Render one branded HTML email. `intro` and `note` may contain a couple of sentences; `details` is a short
    bulleted list; `cta_*` draws a button. All text is HTML-escaped."""
    base = _base()
    brand = "#4f46e5"
    logo_html = (
        f'<img src="{_esc(base)}/email-logo.png" width="252" height="43" alt="RADIS by Allatone" '
        f'style="display:block;border:0;outline:none;text-decoration:none;height:43px;width:252px;">'
        if base else
        f'<span style="font-size:22px;font-weight:800;letter-spacing:2px;color:{brand};">RADIS</span>'
    )
    code_html = ""
    if code:
        code_html = f"""
        <tr><td style="padding:14px 0 6px;">
          <table role="presentation" cellspacing="0" cellpadding="0" border="0" width="100%"><tr>
            <td align="center" style="background:#f1f5ff;border:1px solid #c7d2fe;border-radius:12px;padding:16px 10px;">
              <div style="font-size:12px;letter-spacing:1px;text-transform:uppercase;color:#6366f1;font-weight:700;font-family:Arial,Helvetica,sans-serif;">Your verification code</div>
              <div style="font-size:34px;letter-spacing:10px;font-weight:800;color:#1e293b;font-family:'Courier New',monospace;padding-top:6px;">{_esc(code)}</div>
            </td></tr></table></td></tr>"""
    cta_html = ""
    if cta_label and cta_url:
        cta_html = f"""
        <tr><td style="padding:14px 0 6px;">
          <table role="presentation" cellspacing="0" cellpadding="0" border="0" width="100%"><tr>
            <td align="center" style="border-radius:12px;background:linear-gradient(90deg,#4f46e5,#0ea5e9);
                       box-shadow:0 8px 20px rgba(79,70,229,0.28);">
              <a href="{_esc(cta_url)}" target="_blank"
                 style="display:block;padding:15px 26px;font-size:15px;font-weight:800;color:#ffffff;letter-spacing:.3px;
                        text-decoration:none;border-radius:12px;font-family:Arial,Helvetica,sans-serif;">&#128274;&nbsp;&nbsp;{_esc(cta_label)}</a>
            </td></tr></table></td></tr>
          <tr><td style="padding:10px 0 2px;">
            <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0">
              <tr><td style="background:#f8fafc;border:1px solid #e2e8f0;border-left:3px solid #0ea5e9;border-radius:10px;padding:12px 14px;">
                <div style="font-size:11px;letter-spacing:.8px;text-transform:uppercase;color:#64748b;font-weight:700;
                            font-family:Arial,Helvetica,sans-serif;padding-bottom:4px;">Or paste this secure link</div>
                <a href="{_esc(cta_url)}" style="font-size:13px;color:#4f46e5;font-family:'Courier New',monospace;
                            word-break:break-all;text-decoration:none;line-height:1.5;">{_esc(cta_url)}</a>
              </td></tr></table></td></tr>"""
    details_html = ""
    if details:
        items = "".join(
            f'<tr><td style="padding:3px 0;font-size:14px;color:#475569;font-family:Arial,Helvetica,sans-serif;">'
            f'<span style="color:#4f46e5;font-weight:700;">•</span>&nbsp;&nbsp;{_esc(d)}</td></tr>' for d in details)
        details_html = f'<tr><td style="padding:6px 0 2px;"><table role="presentation" cellspacing="0" cellpadding="0" border="0">{items}</table></td></tr>'
    note_html = (f'<tr><td style="padding:14px 0 0;font-size:13px;color:#94a3b8;line-height:1.5;'
                 f'font-family:Arial,Helvetica,sans-serif;">{_esc(note)}</td></tr>') if note else ""
    foot = footer or operator()
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:0;background:#f1f5f9;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="background:#f1f5f9;">
    <tr><td align="center" style="padding:28px 16px;">
      <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="max-width:520px;width:100%;">
        <tr><td style="padding:4px 4px 18px;">{logo_html}</td></tr>
        <tr><td style="background:#ffffff;border:1px solid #e2e8f0;border-radius:16px;padding:30px 30px 26px;
                       box-shadow:0 8px 28px rgba(15,23,42,0.06);">
          <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0">
            <tr><td style="height:4px;background:linear-gradient(90deg,#4f46e5,#0ea5e9);border-radius:4px;width:46px;"></td></tr>
            <tr><td style="padding:16px 0 8px;font-size:21px;font-weight:800;color:#0f172a;
                           font-family:Arial,Helvetica,sans-serif;">{_esc(title)}</td></tr>
            <tr><td style="font-size:15px;color:#334155;line-height:1.6;font-family:Arial,Helvetica,sans-serif;">{_esc(intro)}</td></tr>
            {code_html}
            {cta_html}
            {details_html}
            {note_html}
          </table>
        </td></tr>
        <tr><td style="padding:18px 6px 4px;font-size:12px;color:#94a3b8;line-height:1.6;
                       font-family:Arial,Helvetica,sans-serif;">
          {_esc(foot)}<br>This is an automated message from RADIS. Please do not reply to this email.</td></tr>
      </table>
    </td></tr>
  </table>
</body></html>"""
