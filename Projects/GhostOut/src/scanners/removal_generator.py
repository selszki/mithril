#!/usr/bin/env python3
"""
GhostOut Removal Request Generator
Generates legally-compliant removal requests under GDPR, CCPA, CPRA, BSI, and generic frameworks.
"""
import hashlib, re, textwrap
from datetime import datetime, timezone
from typing import Optional

from models import (
    IdentityInput, DataBroker, RemovalRequest, RemovalFramework,
    RemovalStatus, RemovalCampaign, ScanCampaign, ScanResult, ScanSummary
)


# ── GDPR Article 17 Template ─────────────────────────────────────────────────

GDPR_TEMPLATE = textwrap.dedent("""
To Whom It May Concern:

I am writing to request the erasure of personal data concerning me, pursuant to
Article 17 of the General Data Protection Regulation (EU) 2016/679 ("GDPR").

IDENTIFYING INFORMATION:
Name: {full_name}
Email: {email}
Phone: {phone}
Address: {address}

DATA SOUGHT TO BE ERASED:
I request that you erase all personal data concerning me held by your organization,
including but not limited to:
- My name and identifying information ({full_name})
- Any associated email addresses ({email})
- Any associated phone numbers ({phone})
- Any associated addresses ({address})
- Any records linking the above information

GROUNDS FOR ERASURE:
Under Article 17(1) GDPR, I am entitled to obtain erasure when:
(a) the personal data are no longer necessary in relation to the purposes for which
    they were collected;
(c) I withdraw my consent and there is no other legal basis for processing;
(d) I object to the processing and there are no overriding legitimate grounds.

Additionally, under Article 17(3), please confirm whether any exception applies.

REQUEST:
1. Confirm receipt of this request within 72 hours.
2. Complete the erasure without undue delay and no later than one month.
3. Notify any third parties to whom you have disclosed my data of this erasure request.
4. Provide written confirmation when erasure is complete.

If you believe an exception applies under Article 17(3), please inform me of the
specific grounds within the response deadline.

Sincerely,
{full_name}
Date: {date}
""").strip()


# ── CCPA / CPRA Template ─────────────────────────────────────────────────────

CCPA_TEMPLATE = textwrap.dedent("""
CALIFORNIA PRIVACY RIGHTS ACT / CCPA OPT-OUT REQUEST

To: {broker_name}
Privacy Officer

I, {full_name}, residing in California, request that {broker_name} delete
all personal information about me and refrain from selling or sharing my data.

CALIFORNIA CONSUMER RIGHTS UNDER CCPA/CPRA:
- Right to know what personal information is collected
- Right to delete personal information
- Right to opt out of sale/sharing of personal information
- Right to non-discrimination

MY INFORMATION:
Name: {full_name}
Email: {email}
Phone: {phone}

DATA SUBJECT REQUESTS:
Please DELETE all personal information about me in your possession
and confirm the categories of data that was deleted.

If you have sold or shared my information, please also disclose:
- Categories of information sold/shared
- Third parties to whom information was sold
- Date range of sale/sharing

I declare under penalty of perjury that I am the subject of this request
and that I reside in California.

{full_name}
Date: {date}
""").strip()


# ── Generic Opt-Out Template ──────────────────────────────────────────────────

GENERIC_TEMPLATE = textwrap.dedent("""
DATA REMOVAL / OPT-OUT REQUEST

To the Privacy Team at {broker_name}:

I am requesting the removal of my personal information from your service.

MY INFORMATION:
Name: {full_name}
Email: {email}
Phone: {phone}
Address: {address}

REQUEST:
Please remove all records associated with the above information from your
database and any shared or sold data sets. Do not retain copies.

If your organization requires identity verification to process this request,
please use the minimum necessary information (e.g., name + email) and
delete verification data immediately after processing.

I expect confirmation of removal within 30 days.

{full_name}
Date: {date}
""").strip()


# ── Framework Router ─────────────────────────────────────────────────────────

TEMPLATES = {
    RemovalFramework.GDPR: GDPR_TEMPLATE,
    RemovalFramework.CCPA: CCPA_TEMPLATE,
    RemovalFramework.CPRA: CCPA_TEMPLATE,
    RemovalFramework.BSI: GENERIC_TEMPLATE,
    RemovalFramework.GENERIC: GENERIC_TEMPLATE,
}


def generate_request(
    broker: DataBroker,
    identity: IdentityInput,
    request_id: str,
) -> RemovalRequest:
    """Generate a RemovalRequest for a broker/identity pair."""
    template = TEMPLATES.get(broker.framework, GENERIC_TEMPLATE)

    request_email = f"privacy-{request_id[:8]}@user-mail.invalid"

    return RemovalRequest(
        id=request_id,
        broker_id=broker.id,
        broker_name=broker.name,
        identity_hash=_identity_hash(identity),
        framework=broker.framework,
        status=RemovalStatus.PENDING,
        request_email=request_email,
        notes=f"Framework: {broker.framework.value}. Difficulty: {broker.scrape_difficulty}.",
        created_at=datetime.now(timezone.utc),
    )


def generate_email_body(
    broker: DataBroker,
    identity: IdentityInput,
) -> str:
    """Generate the email body for a removal request."""
    template = TEMPLATES.get(broker.framework, GENERIC_TEMPLATE)
    return template.format(
        broker_name=broker.name,
        full_name=identity.display_name(),
        email=identity.email or "N/A",
        phone=identity.phone or "N/A",
        address=_format_address(identity),
        date=datetime.now(timezone.utc).strftime("%Y-%m-%d"),
    )


def generate_email_subject(broker: DataBroker, identity: IdentityInput) -> str:
    """Generate an appropriate email subject line."""
    framework_subjects = {
        RemovalFramework.GDPR: f"GDPR Article 17 Erasure Request — {identity.display_name()}",
        RemovalFramework.CCPA: f"CCPA/CPRA Deletion Request — {identity.display_name()}",
        RemovalFramework.CPRA: f"CCPA/CPRA Deletion Request — {identity.display_name()}",
        RemovalFramework.GENERIC: f"Data Removal Request — {identity.display_name()}",
    }
    return framework_subjects.get(broker.framework, f"Privacy Request — {identity.display_name()}")


# ── Helpers ──────────────────────────────────────────────────────────────────

def _identity_hash(identity: IdentityInput) -> str:
    """SHA-256 of email (or phone) — used to link requests without storing PII."""
    key = identity.email or identity.phone or identity.display_name()
    return hashlib.sha256(key.encode()).hexdigest()


def _format_address(identity: IdentityInput) -> str:
    parts = [p for p in [identity.address, identity.city, identity.state, identity.zip_code] if p]
    return ", ".join(parts) or "N/A"


def build_scan_summary(campaign: ScanCampaign) -> ScanSummary:
    """Build a human-readable scan summary from a completed campaign."""
    by_cat: dict[str, int] = {}
    high_risk = medium_risk = low_risk = 0
    profiles_found = 0

    for result in campaign.results:
        if not result.profile.found:
            continue
        profiles_found += 1
        cat = result.broker.category.value
        by_cat[cat] = by_cat.get(cat, 0) + 1
        risk = result.profile.risk_level.value
        if risk in ("high", "critical"):
            high_risk += 1
        elif risk == "medium":
            medium_risk += 1
        else:
            low_risk += 1

    return ScanSummary(
        total_brokers_scanned=campaign.brokers_scanned,
        profiles_found=profiles_found,
        high_risk=high_risk,
        medium_risk=medium_risk,
        low_risk=low_risk,
        by_category=by_cat,
    )


# ── CLI ───────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    from scanners.broker_registry import get_broker

    identity = IdentityInput(
        full_name="Jane Doe",
        email="jane.doe@example.com",
        phone="555-123-4567",
        city="San Francisco",
        state="CA",
        zip_code="94102",
    )

    broker = get_broker("spokeo") or get_broker("acxiom")
    if broker:
        req = generate_request(broker, identity, "test-req-001")
        body = generate_email_body(broker, identity)
        subject = generate_email_subject(broker, identity)
        print(f"[{broker.framework.value.upper()}] {broker.name}")
        print(f"Subject: {subject}")
        print(f"\n{body[:300]}...")
