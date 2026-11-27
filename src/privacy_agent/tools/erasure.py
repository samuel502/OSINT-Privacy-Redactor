"""Tool 4 (action): draft a legal erasure request. Drafts only; nothing is ever sent.

Every draft cites GDPR Art. 17, UK GDPR Art. 17 and CCPA section 1798.105 in one paragraph,
"whichever applies to me", so the user never has to pick a jurisdiction.
"""
from __future__ import annotations

import re

from ..schema import result, validate_email

SUBJECT = "Request for erasure of personal data (GDPR / UK GDPR Art. 17, CCPA s. 1798.105)"
LEGAL = ("Under Article 17 of the General Data Protection Regulation (GDPR), Article 17 of the UK GDPR, "
         "and section 1798.105 of the California Consumer Privacy Act (CCPA, Cal. Civ. Code), "
         "whichever applies to me, I request that you erase all personal data you hold about me, "
         "and that you notify any recipients, processors or service providers to do the same. "
         "I expect a response within one month of receipt, or within the period the applicable "
         "law sets.")


def _norm_domain(s: str) -> str:
    s = re.sub(r"^https?://", "", s.strip().lower())
    return re.sub(r"^www\.", "", s).split("/")[0]


def draft_erasure_request(email: str, platform_domain: str, full_name: str | None = None) -> dict:
    email = validate_email(email)
    domain = _norm_domain(platform_domain or "")
    if not domain or "." not in domain:
        return result("error", source="template", error=f"Invalid platform domain: {platform_domain!r}")
    name_line = f"Name: {full_name}\n" if full_name else ""
    body = (
        f"To: Privacy / Data Protection Team, {domain}\n\n"
        f"Subject: {SUBJECT}\n\n"
        f"{name_line}Account email: {email}\n\n"
        f"{LEGAL}\n\n"
        "Please erase the account and all associated personal data, including backups where "
        "technically feasible, and confirm completion to this address. If you need to verify my "
        "identity, reply to this email and tell me what you need.\n\n"
        "Thank you."
    )
    return result("ok", {"platform": domain, "subject": SUBJECT, "body": body},
                  "template",
                  note="Draft only; NOT sent. Find the service's privacy contact in its privacy policy. "
                       "Not legal advice.")
